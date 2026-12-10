package cmd

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/opf/openproject-cli/components/configuration"
	openerrors "github.com/opf/openproject-cli/components/errors"
	"github.com/opf/openproject-cli/components/printer"
)

func TestInvalidOutputFormatStopsCommand(t *testing.T) {
	testingPrinter := &printer.TestingPrinter{}
	printer.Init(testingPrinter)
	outputFormat = "yaml"
	t.Cleanup(func() {
		outputFormat = "text"
		_ = printer.InitRenderer("text")
	})

	err := rootCmd.PersistentPreRunE(rootCmd, nil)
	if !errors.Is(err, openerrors.ErrHandled) {
		t.Fatalf("PersistentPreRunE error = %v, want ErrHandled", err)
	}
	if count := strings.Count(testingPrinter.ErrResult, "[ERROR]"); count != 1 {
		t.Errorf("error diagnostic count = %d, want 1; stderr: %q", count, testingPrinter.ErrResult)
	}
	if testingPrinter.Result != "" {
		t.Errorf("stdout = %q, want empty", testingPrinter.Result)
	}
}

func TestLoginOAuth_EndToEndAndRefreshPersistence(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("OP_CLI_HOST", "")
	t.Setenv("OP_CLI_TOKEN", "")
	_ = os.Unsetenv("OP_CLI_HOST")
	_ = os.Unsetenv("OP_CLI_TOKEN")
	t.Setenv(configuration.EnvProfile, "work")
	t.Setenv(configuration.EnvOAuthClientID, "env-client-id")

	tp := &printer.TestingPrinter{}
	printer.Init(tp)
	_ = printer.InitRenderer("text")

	var (
		gotTokenGrant   string
		gotClientID     string
		gotMeAuthHeader string
		refreshCount    int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openproject/api/v3":
			// Simulate an auth-required OpenProject instance.
			w.Header().Set("Link", `</openproject/api/v3/openapi.json>; rel="describedby"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errorIdentifier":"urn:openproject-org:api:v3:errors:Unauthenticated"}`))
		case "/openproject/oauth/token":
			_ = r.ParseForm()
			gotTokenGrant = r.FormValue("grant_type")
			gotClientID = r.FormValue("client_id")
			w.Header().Set("Content-Type", "application/json")
			if gotTokenGrant == "refresh_token" {
				refreshCount++
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "refreshed-access-tok",
					"refresh_token": "refreshed-refresh-tok",
					"expires_in":    7200,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "initial-access-tok",
				"refresh_token": "initial-refresh-tok",
				"expires_in":    3600,
			})
		case "/openproject/api/v3/users/me":
			gotMeAuthHeader = r.Header.Get("Authorization")
			if gotMeAuthHeader == "Bearer initial-access-tok" || gotMeAuthHeader == "Bearer refreshed-access-tok" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":7,"name":"Jane Doe","login":"jdoe"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	origOpen := openBrowserFunc
	origOAuth := loginOAuth
	origHost := loginHost
	origClientID := loginClientID
	origPort := loginRedirectPort
	origURI := loginRedirectURI
	t.Cleanup(func() {
		openBrowserFunc = origOpen
		loginOAuth = origOAuth
		loginHost = origHost
		loginClientID = origClientID
		loginRedirectPort = origPort
		loginRedirectURI = origURI
	})

	openBrowserFunc = func(authURL *url.URL) error {
		q := authURL.Query()
		cbURI := q.Get("redirect_uri")
		state := q.Get("state")
		go func() {
			u, _ := url.Parse(cbURI)
			u.RawQuery = url.Values{"code": {"code-123"}, "state": {state}}.Encode()
			if resp, err := http.Get(u.String()); err == nil {
				_ = resp.Body.Close()
			}
		}()
		return nil
	}

	loginOAuth = true
	loginHost = srv.URL + "/openproject"
	loginClientID = "" // exercises OP_CLI_OAUTH_CLIENT_ID fallback
	loginRedirectPort = 0
	loginRedirectURI = ""

	if err := login(loginCmd, nil); err != nil {
		t.Fatalf("login failed: %v (stderr: %s)", err, tp.ErrResult)
	}

	if gotTokenGrant != "authorization_code" {
		t.Errorf("grant_type = %q, want authorization_code", gotTokenGrant)
	}
	if gotClientID != "env-client-id" {
		t.Errorf("client_id = %q, want env-client-id", gotClientID)
	}
	if gotMeAuthHeader != "Bearer initial-access-tok" {
		t.Errorf("users/me Authorization = %q, want Bearer initial-access-tok", gotMeAuthHeader)
	}

	prof, err := configuration.ReadProfile("work")
	if err != nil {
		t.Fatal(err)
	}
	if !prof.IsOAuth() || prof.Token != "initial-access-tok" || prof.RefreshToken != "initial-refresh-tok" || prof.ClientID != "env-client-id" {
		t.Fatalf("stored profile mismatch: %+v", prof)
	}

	// Simulate an expiring token on disk and run whoamiEntry; it should refresh
	// automatically and persist the new tokens back to the INI file.
	prof.ExpiresAt = time.Now().UTC().Add(15 * time.Second)
	if err := configuration.WriteProfile(prof); err != nil {
		t.Fatal(err)
	}

	entry, err := whoamiEntry("work")
	if err != nil {
		t.Fatalf("whoamiEntry failed: %v (stderr: %s)", err, tp.ErrResult)
	}
	if entry.User.Name != "Jane Doe" {
		t.Errorf("whoami user = %q, want Jane Doe", entry.User.Name)
	}
	if refreshCount != 1 {
		t.Errorf("refreshCount = %d, want 1", refreshCount)
	}

	persisted, err := configuration.ReadProfile("work")
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Token != "refreshed-access-tok" || persisted.RefreshToken != "refreshed-refresh-tok" {
		t.Errorf("persisted tokens not updated: token=%q refresh=%q", persisted.Token, persisted.RefreshToken)
	}
}
