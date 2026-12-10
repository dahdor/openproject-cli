package oauth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/opf/openproject-cli/components/oauth"
)

func TestPKCE_RFC7636Vector(t *testing.T) {
	// RFC 7636 Appendix B test vector.
	const (
		verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		wantChall = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	)
	if got := oauth.CodeChallenge(verifier); got != wantChall {
		t.Errorf("CodeChallenge(%q) = %q, want %q", verifier, got, wantChall)
	}
}

func TestGenerateCodeVerifierAndState(t *testing.T) {
	v1, err := oauth.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	v2, err := oauth.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	if len(v1) != 43 {
		t.Errorf("verifier length = %d, want 43", len(v1))
	}
	if strings.ContainsAny(v1, "+/=") {
		t.Errorf("verifier %q contains non-base64url characters", v1)
	}
	if v1 == v2 {
		t.Error("expected two generated verifiers to differ")
	}

	s1, err := oauth.GenerateState()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := oauth.GenerateState()
	if err != nil {
		t.Fatal(err)
	}
	if len(s1) != 22 {
		t.Errorf("state length = %d, want 22", len(s1))
	}
	if strings.ContainsAny(s1, "+/=") {
		t.Errorf("state %q contains non-base64url characters", s1)
	}
	if s1 == s2 {
		t.Error("expected two generated states to differ")
	}
}

func TestEndpoints_RespectSubPath(t *testing.T) {
	cases := []struct {
		host      string
		wantAuth  string
		wantToken string
	}{
		{"https://community.openproject.org", "/oauth/authorize", "/oauth/token"},
		{"https://community.openproject.org/", "/oauth/authorize", "/oauth/token"},
		{"https://devgitlab.inelectra.com/openproject", "/openproject/oauth/authorize", "/openproject/oauth/token"},
		{"https://devgitlab.inelectra.com/openproject/", "/openproject/oauth/authorize", "/openproject/oauth/token"},
	}

	for _, tc := range cases {
		u, err := url.Parse(tc.host)
		if err != nil {
			t.Fatal(err)
		}
		authURL := oauth.AuthorizeURL(u, "cid", "http://127.0.0.1:8976/callback", "api_v3", "st", "ch")
		if authURL.Path != tc.wantAuth {
			t.Errorf("AuthorizeURL(%q).Path = %q, want %q", tc.host, authURL.Path, tc.wantAuth)
		}
		tokURL := oauth.TokenURL(u)
		if tokURL.Path != tc.wantToken {
			t.Errorf("TokenURL(%q).Path = %q, want %q", tc.host, tokURL.Path, tc.wantToken)
		}
	}
}

func TestLogin_LoopbackCallbackAndTokenExchangeWithSubPath(t *testing.T) {
	var (
		gotTokenPath     string
		gotGrantType     string
		gotClientID      string
		gotCode          string
		gotRedirectURI   string
		gotCodeVerifier  string
		gotChallenge     string
		gotChallengeMeth string
		gotScope         string
		gotResponseType  string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTokenPath = r.URL.Path
		if r.Method != http.MethodPost {
			t.Errorf("token request method = %s, want POST", r.Method)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotGrantType = r.FormValue("grant_type")
		gotClientID = r.FormValue("client_id")
		gotCode = r.FormValue("code")
		gotRedirectURI = r.FormValue("redirect_uri")
		gotCodeVerifier = r.FormValue("code_verifier")

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "access-xyz",
			"token_type":    "Bearer",
			"expires_in":    7200,
			"refresh_token": "refresh-abc",
			"scope":         "api_v3",
		})
	}))
	t.Cleanup(srv.Close)

	hostURL, err := url.Parse(srv.URL + "/openproject")
	if err != nil {
		t.Fatal(err)
	}

	var printedURL string
	tok, err := oauth.Login(context.Background(), oauth.LoginOptions{
		Host:         hostURL,
		ClientID:     "my-client-id",
		RedirectPort: 0,
		Timeout:      5 * time.Second,
		HTTPClient:   srv.Client(),
		OnAuthorizeURL: func(raw string) {
			printedURL = raw
		},
		OpenBrowser: func(authURL *url.URL) error {
			q := authURL.Query()
			gotResponseType = q.Get("response_type")
			gotScope = q.Get("scope")
			gotChallenge = q.Get("code_challenge")
			gotChallengeMeth = q.Get("code_challenge_method")
			cbURI := q.Get("redirect_uri")
			state := q.Get("state")

			go func() {
				// Non-callback request (like browser favicon) must not fail the flow.
				cbParsed, _ := url.Parse(cbURI)
				favURL := *cbParsed
				favURL.Path = "/favicon.ico"
				if resp, err := http.Get(favURL.String()); err == nil {
					_ = resp.Body.Close()
				}

				cbParsed.RawQuery = url.Values{
					"code":  {"auth-code-123"},
					"state": {state},
				}.Encode()
				resp, err := http.Get(cbParsed.String())
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}

	if printedURL == "" {
		t.Error("expected OnAuthorizeURL to receive the authorize URL")
	}
	if !strings.Contains(printedURL, "/openproject/oauth/authorize?") {
		t.Errorf("authorize URL %q missing sub-path /openproject/oauth/authorize", printedURL)
	}
	if gotResponseType != "code" {
		t.Errorf("response_type = %q, want code", gotResponseType)
	}
	if gotScope != "api_v3" {
		t.Errorf("scope = %q, want api_v3", gotScope)
	}
	if gotChallengeMeth != "S256" {
		t.Errorf("code_challenge_method = %q, want S256", gotChallengeMeth)
	}
	if gotTokenPath != "/openproject/oauth/token" {
		t.Errorf("token endpoint path = %q, want /openproject/oauth/token", gotTokenPath)
	}
	if gotGrantType != "authorization_code" {
		t.Errorf("grant_type = %q, want authorization_code", gotGrantType)
	}
	if gotClientID != "my-client-id" {
		t.Errorf("client_id = %q, want my-client-id", gotClientID)
	}
	if gotCode != "auth-code-123" {
		t.Errorf("code = %q, want auth-code-123", gotCode)
	}
	if !strings.HasPrefix(gotRedirectURI, "http://127.0.0.1:") || !strings.HasSuffix(gotRedirectURI, "/callback") {
		t.Errorf("redirect_uri = %q, want http://127.0.0.1:<port>/callback", gotRedirectURI)
	}
	if oauth.CodeChallenge(gotCodeVerifier) != gotChallenge {
		t.Errorf("code_verifier does not match code_challenge")
	}

	if tok.AccessToken != "access-xyz" {
		t.Errorf("AccessToken = %q, want access-xyz", tok.AccessToken)
	}
	if tok.RefreshToken != "refresh-abc" {
		t.Errorf("RefreshToken = %q, want refresh-abc", tok.RefreshToken)
	}
	if tok.ExpiresAt.IsZero() {
		t.Error("expected non-zero ExpiresAt")
	}
	if delta := time.Until(tok.ExpiresAt); delta < 7100*time.Second || delta > 7210*time.Second {
		t.Errorf("ExpiresAt delta = %s, want ~7200s", delta)
	}
}

func TestLogin_StateMismatchReturnsError(t *testing.T) {
	hostURL, _ := url.Parse("https://example.com/openproject")

	_, err := oauth.Login(context.Background(), oauth.LoginOptions{
		Host:         hostURL,
		ClientID:     "cid",
		RedirectPort: 0,
		Timeout:      5 * time.Second,
		OpenBrowser: func(authURL *url.URL) error {
			cbURI := authURL.Query().Get("redirect_uri")
			go func() {
				u, _ := url.Parse(cbURI)
				u.RawQuery = url.Values{
					"code":  {"abc"},
					"state": {"wrong-state"},
				}.Encode()
				if resp, err := http.Get(u.String()); err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "state mismatch") {
		t.Fatalf("expected state mismatch error, got: %v", err)
	}
}

func TestLogin_CallbackOAuthError(t *testing.T) {
	hostURL, _ := url.Parse("https://example.com")

	_, err := oauth.Login(context.Background(), oauth.LoginOptions{
		Host:         hostURL,
		ClientID:     "cid",
		RedirectPort: 0,
		Timeout:      5 * time.Second,
		OpenBrowser: func(authURL *url.URL) error {
			cbURI := authURL.Query().Get("redirect_uri")
			go func() {
				u, _ := url.Parse(cbURI)
				u.RawQuery = url.Values{
					"error":             {"access_denied"},
					"error_description": {"user declined"},
				}.Encode()
				if resp, err := http.Get(u.String()); err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("expected access_denied error, got: %v", err)
	}
}

func TestLogin_CustomRedirectURI(t *testing.T) {
	var gotRedirectURI string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotRedirectURI = r.FormValue("redirect_uri")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-custom",
			"expires_in":   3600,
		})
	}))
	t.Cleanup(srv.Close)

	hostURL, _ := url.Parse(srv.URL)
	tok, err := oauth.Login(context.Background(), oauth.LoginOptions{
		Host:        hostURL,
		ClientID:    "cid",
		RedirectURI: "http://127.0.0.1:0/custom/cb",
		Timeout:     5 * time.Second,
		HTTPClient:  srv.Client(),
		OpenBrowser: func(authURL *url.URL) error {
			cbURI := authURL.Query().Get("redirect_uri")
			state := authURL.Query().Get("state")
			go func() {
				u, _ := url.Parse(cbURI)
				u.RawQuery = url.Values{"code": {"c1"}, "state": {state}}.Encode()
				if resp, err := http.Get(u.String()); err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Login with custom redirect URI failed: %v", err)
	}
	if tok.AccessToken != "tok-custom" {
		t.Errorf("AccessToken = %q, want tok-custom", tok.AccessToken)
	}
	if !strings.HasSuffix(gotRedirectURI, "/custom/cb") {
		t.Errorf("redirect_uri = %q, want suffix /custom/cb", gotRedirectURI)
	}
}

func TestRefreshToken_PreservesOrRotatesRefreshToken(t *testing.T) {
	t.Run("rotated refresh token", func(t *testing.T) {
		var gotPath, gotGrant, gotClient, gotRefresh string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			_ = r.ParseForm()
			gotGrant = r.FormValue("grant_type")
			gotClient = r.FormValue("client_id")
			gotRefresh = r.FormValue("refresh_token")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "new-access",
				"refresh_token": "new-refresh",
				"expires_in":    3600,
			})
		}))
		t.Cleanup(srv.Close)

		hostURL, _ := url.Parse(srv.URL + "/openproject")
		tok, err := oauth.RefreshToken(context.Background(), srv.Client(), hostURL, "cid", "old-refresh")
		if err != nil {
			t.Fatalf("RefreshToken failed: %v", err)
		}
		if gotPath != "/openproject/oauth/token" {
			t.Errorf("path = %q, want /openproject/oauth/token", gotPath)
		}
		if gotGrant != "refresh_token" || gotClient != "cid" || gotRefresh != "old-refresh" {
			t.Errorf("unexpected form values: grant=%q client=%q refresh=%q", gotGrant, gotClient, gotRefresh)
		}
		if tok.AccessToken != "new-access" || tok.RefreshToken != "new-refresh" {
			t.Errorf("got token=%q refresh=%q", tok.AccessToken, tok.RefreshToken)
		}
	})

	t.Run("server omits refresh token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "new-access-2",
				"expires_in":   1800,
			})
		}))
		t.Cleanup(srv.Close)

		hostURL, _ := url.Parse(srv.URL)
		tok, err := oauth.RefreshToken(context.Background(), srv.Client(), hostURL, "cid", "keep-refresh")
		if err != nil {
			t.Fatalf("RefreshToken failed: %v", err)
		}
		if tok.RefreshToken != "keep-refresh" {
			t.Errorf("RefreshToken = %q, want keep-refresh", tok.RefreshToken)
		}
	})
}
