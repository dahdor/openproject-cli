package requests_test

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/opf/openproject-cli/components/requests"
)

func serverPath(t *testing.T, basePath string, request func()) string {
	t.Helper()

	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Path
	}))
	t.Cleanup(server.Close)

	host, err := url.Parse(server.URL + basePath)
	if err != nil {
		t.Fatal(err)
	}
	requests.Init(host, "token", false)

	request()
	return got
}

func TestDo_ResolvesPathAgainstHost(t *testing.T) {
	tests := []struct {
		name     string
		basePath string
		path     string
		want     string
	}{
		{"no sub-path, cli path", "", "/api/v3/projects", "/api/v3/projects"},
		{"no sub-path, href", "", "/api/v3/projects/1/types", "/api/v3/projects/1/types"},
		{"sub-path, cli path", "/openproject", "/api/v3/projects", "/openproject/api/v3/projects"},
		{"sub-path, href from response", "/openproject", "/openproject/api/v3/projects/1/types", "/openproject/api/v3/projects/1/types"},
		{"sub-path with trailing slash, cli path", "/openproject/", "/api/v3/projects", "/openproject/api/v3/projects"},
		{"sub-path with trailing slash, href", "/openproject/", "/openproject/api/v3/projects", "/openproject/api/v3/projects"},
		{"sub-path, cli path sharing the prefix text", "/api", "/api/v3/projects", "/api/v3/projects"},
		{"sub-path, unrelated path starting with the prefix text", "/open", "/openproject/api", "/open/openproject/api"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := serverPath(t, tt.basePath, func() {
				if _, err := requests.Do("GET", tt.path, nil, nil); err != nil {
					t.Fatal(err)
				}
			})
			if got != tt.want {
				t.Errorf("request path = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProbe_ResolvesPathAgainstHost(t *testing.T) {
	got := serverPath(t, "/openproject", func() {
		if _, _, _, err := requests.Probe("/api/v3"); err != nil {
			t.Fatal(err)
		}
	})

	if want := "/openproject/api/v3"; got != want {
		t.Errorf("probe path = %q, want %q", got, want)
	}
}

func TestDo_AuthHeaderSelection(t *testing.T) {
	var gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	host, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	// OAuth uses Bearer token.
	requests.InitOAuth(host, requests.OAuthConfig{
		AccessToken: "oauth-token-1",
		ExpiresAt:   time.Now().Add(10 * time.Minute),
	}, false)
	if _, err := requests.Do("GET", "/api/v3/users/me", nil, nil); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer oauth-token-1" {
		t.Errorf("OAuth Authorization = %q, want %q", gotAuth, "Bearer oauth-token-1")
	}

	// Re-initializing with API key switches back to Basic auth.
	requests.Init(host, "api-secret", false)
	if _, err := requests.Do("GET", "/api/v3/users/me", nil, nil); err != nil {
		t.Fatal(err)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("apikey:api-secret"))
	if gotAuth != wantBasic {
		t.Errorf("API key Authorization = %q, want %q", gotAuth, wantBasic)
	}
}

func TestDo_OAuthProactiveRefreshWithinLeeway(t *testing.T) {
	var (
		refreshCalls int
		apiCalls     int
		gotAPIAuth   string
		gotRefresh   string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openproject/oauth/token":
			refreshCalls++
			_ = r.ParseForm()
			gotRefresh = r.FormValue("refresh_token")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "fresh-access",
				"refresh_token": "fresh-refresh",
				"expires_in":    3600,
			})
		case "/openproject/api/v3/users/me":
			apiCalls++
			gotAPIAuth = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"id":1}`))
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	host, err := url.Parse(server.URL + "/openproject")
	if err != nil {
		t.Fatal(err)
	}

	var persistedAccess, persistedRefresh string
	var persistedExpires time.Time
	requests.InitOAuth(host, requests.OAuthConfig{
		AccessToken:  "expiring-access",
		RefreshToken: "old-refresh",
		ClientID:     "cid",
		ExpiresAt:    time.Now().Add(30 * time.Second), // within 60s refresh window
		OnRefresh: func(accessToken, refreshToken string, expiresAt time.Time) error {
			persistedAccess = accessToken
			persistedRefresh = refreshToken
			persistedExpires = expiresAt
			return nil
		},
	}, false)

	if _, err := requests.Do("GET", "/api/v3/users/me", nil, nil); err != nil {
		t.Fatalf("Do failed: %v", err)
	}

	if refreshCalls != 1 {
		t.Errorf("refreshCalls = %d, want 1", refreshCalls)
	}
	if apiCalls != 1 {
		t.Errorf("apiCalls = %d, want 1", apiCalls)
	}
	if gotRefresh != "old-refresh" {
		t.Errorf("refresh_token sent = %q, want old-refresh", gotRefresh)
	}
	if gotAPIAuth != "Bearer fresh-access" {
		t.Errorf("API Authorization = %q, want Bearer fresh-access", gotAPIAuth)
	}
	if persistedAccess != "fresh-access" || persistedRefresh != "fresh-refresh" || persistedExpires.IsZero() {
		t.Errorf("OnRefresh received access=%q refresh=%q expires=%v", persistedAccess, persistedRefresh, persistedExpires)
	}
}

func TestDo_OAuthRefreshOn401AndRetryOnceWithBody(t *testing.T) {
	var (
		refreshCalls int
		apiCalls     int
		seenAuths    []string
		seenBodies   []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openproject/oauth/token":
			refreshCalls++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "retried-access",
				"refresh_token": "retried-refresh",
				"expires_in":    3600,
			})
		case "/openproject/api/v3/work_packages":
			apiCalls++
			seenAuths = append(seenAuths, r.Header.Get("Authorization"))
			body, _ := io.ReadAll(r.Body)
			seenBodies = append(seenBodies, string(body))
			if apiCalls == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"expired"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":42}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	host, err := url.Parse(server.URL + "/openproject")
	if err != nil {
		t.Fatal(err)
	}

	var persistedAccess string
	requests.InitOAuth(host, requests.OAuthConfig{
		AccessToken:  "revoked-access",
		RefreshToken: "valid-refresh",
		ClientID:     "cid",
		ExpiresAt:    time.Now().Add(10 * time.Minute), // not expired locally, triggers 401 path
		OnRefresh: func(accessToken, refreshToken string, expiresAt time.Time) error {
			persistedAccess = accessToken
			return nil
		},
	}, false)

	resp, err := requests.Do("POST", "/api/v3/work_packages", nil, &requests.RequestData{
		ContentType: "application/json",
		Body:        strings.NewReader(`{"subject":"hello"}`),
	})
	if err != nil {
		t.Fatalf("Do failed: %v", err)
	}
	if string(resp) != `{"id":42}` {
		t.Errorf("response = %q, want {\"id\":42}", string(resp))
	}
	if refreshCalls != 1 {
		t.Errorf("refreshCalls = %d, want 1", refreshCalls)
	}
	if apiCalls != 2 {
		t.Errorf("apiCalls = %d, want 2", apiCalls)
	}
	if len(seenAuths) != 2 || seenAuths[0] != "Bearer revoked-access" || seenAuths[1] != "Bearer retried-access" {
		t.Errorf("seenAuths = %v", seenAuths)
	}
	if len(seenBodies) != 2 || seenBodies[0] != `{"subject":"hello"}` || seenBodies[1] != `{"subject":"hello"}` {
		t.Errorf("seenBodies = %v, want body replayed on retry", seenBodies)
	}
	if persistedAccess != "retried-access" {
		t.Errorf("persistedAccess = %q, want retried-access", persistedAccess)
	}
}

func TestDo_OAuth401DoesNotRetryInfinitely(t *testing.T) {
	var refreshCalls, apiCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			refreshCalls++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "still-bad",
				"expires_in":   3600,
			})
		default:
			apiCalls++
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"unauthorized"}`))
		}
	}))
	t.Cleanup(server.Close)

	host, _ := url.Parse(server.URL)
	requests.InitOAuth(host, requests.OAuthConfig{
		AccessToken:  "bad",
		RefreshToken: "ref",
		ClientID:     "cid",
		ExpiresAt:    time.Now().Add(10 * time.Minute),
	}, false)

	if _, err := requests.Do("GET", "/api/v3/users/me", nil, nil); err == nil {
		t.Fatal("expected error when retry still returns 401")
	}
	if refreshCalls != 1 || apiCalls != 2 {
		t.Errorf("refreshCalls=%d apiCalls=%d, want 1 and 2", refreshCalls, apiCalls)
	}
}
