package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultRedirectPort    = 8976
	DefaultScope           = "api_v3"
	DefaultCallbackTimeout = 2 * time.Minute

	defaultCallbackPath = "/callback"
	authorizePathSuffix = "/oauth/authorize"
	tokenPathSuffix     = "/oauth/token"
)

// Token holds the OAuth2 token response normalized for storage and use.
type Token struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	Scope        string
	ExpiresAt    time.Time
}

// LoginOptions configures the browser-based OAuth2 Authorization Code + PKCE flow.
type LoginOptions struct {
	Host           *url.URL
	ClientID       string
	RedirectPort   int
	RedirectURI    string
	Scope          string
	Timeout        time.Duration
	HTTPClient     *http.Client
	OpenBrowser    func(*url.URL) error
	OnAuthorizeURL func(string)
}

type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshToken     string `json:"refresh_token"`
	Scope            string `json:"scope"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// GenerateCodeVerifier returns a 32-byte cryptographically random PKCE code
// verifier encoded with base64url without padding (RFC 7636).
func GenerateCodeVerifier() (string, error) {
	return randomBase64URL(32)
}

// CodeChallenge computes the RFC 7636 S256 PKCE code challenge for verifier.
func CodeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// GenerateState returns a 16-byte cryptographically random OAuth2 state token.
func GenerateState() (string, error) {
	return randomBase64URL(16)
}

func randomBase64URL(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// AuthorizeURL builds the OpenProject OAuth2 authorization URL, preserving any
// sub-path configured on host.
func AuthorizeURL(host *url.URL, clientID, redirectURI, scope, state, codeChallenge string) *url.URL {
	u := endpointURL(host, authorizePathSuffix)
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", scope)
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u
}

// TokenURL builds the OpenProject OAuth2 token endpoint URL, preserving any
// sub-path configured on host.
func TokenURL(host *url.URL) *url.URL {
	return endpointURL(host, tokenPathSuffix)
}

func endpointURL(host *url.URL, suffix string) *url.URL {
	u := *host
	u.Path = strings.TrimRight(host.Path, "/") + suffix
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return &u
}

// Login runs the OAuth2 Authorization Code + PKCE browser flow using a local
// loopback callback server and exchanges the returned code for tokens.
func Login(ctx context.Context, opts LoginOptions) (*Token, error) {
	if opts.Host == nil || opts.Host.Scheme == "" || opts.Host.Host == "" {
		return nil, errors.New("oauth host URL is required")
	}
	if strings.TrimSpace(opts.ClientID) == "" {
		return nil, errors.New("oauth client ID is required")
	}

	scope := opts.Scope
	if scope == "" {
		scope = DefaultScope
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultCallbackTimeout
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}

	verifier, err := GenerateCodeVerifier()
	if err != nil {
		return nil, err
	}
	challenge := CodeChallenge(verifier)
	state, err := GenerateState()
	if err != nil {
		return nil, err
	}

	ln, redirectURI, callbackPath, err := listenLoopback(opts.RedirectPort, opts.RedirectURI)
	if err != nil {
		return nil, err
	}

	type callbackResult struct {
		code string
		err  error
	}

	resultCh := make(chan callbackResult, 1)
	serveErrCh := make(chan error, 1)
	var once sync.Once
	deliver := func(res callbackResult) {
		once.Do(func() {
			resultCh <- res
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc(callbackPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if errCode := q.Get("error"); errCode != "" {
			desc := q.Get("error_description")
			msg := errCode
			if desc != "" {
				msg = fmt.Sprintf("%s: %s", errCode, desc)
			}
			writeCallbackHTML(w, http.StatusBadRequest, "Authentication failed", msg)
			deliver(callbackResult{err: fmt.Errorf("oauth authorization failed: %s", msg)})
			return
		}

		gotState := q.Get("state")
		if subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
			writeCallbackHTML(w, http.StatusBadRequest, "Authentication failed", "Invalid state parameter.")
			deliver(callbackResult{err: errors.New("oauth callback state mismatch")})
			return
		}

		code := q.Get("code")
		if code == "" {
			writeCallbackHTML(w, http.StatusBadRequest, "Authentication failed", "Missing authorization code.")
			deliver(callbackResult{err: errors.New("oauth callback missing authorization code")})
			return
		}

		writeCallbackHTML(w, http.StatusOK, "Authentication successful", "You can close this browser tab and return to the terminal.")
		deliver(callbackResult{code: code})
	})

	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
		}
	}()

	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	authURL := AuthorizeURL(opts.Host, opts.ClientID, redirectURI, scope, state, challenge)
	if opts.OnAuthorizeURL != nil {
		opts.OnAuthorizeURL(authURL.String())
	}
	if opts.OpenBrowser != nil {
		_ = opts.OpenBrowser(authURL)
	}

	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var code string
	select {
	case res := <-resultCh:
		if res.err != nil {
			return nil, res.err
		}
		code = res.code
	case err := <-serveErrCh:
		return nil, fmt.Errorf("oauth callback server failed: %w", err)
	case <-waitCtx.Done():
		if errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("timed out waiting for OAuth callback after %s", timeout)
		}
		return nil, waitCtx.Err()
	}

	return ExchangeCode(ctx, httpClient, opts.Host, opts.ClientID, code, redirectURI, verifier)
}

// ExchangeCode exchanges an authorization code and PKCE verifier at <host>/oauth/token.
func ExchangeCode(ctx context.Context, client *http.Client, host *url.URL, clientID, code, redirectURI, codeVerifier string) (*Token, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	}
	return postTokenForm(ctx, client, host, form)
}

// RefreshToken exchanges a refresh token at <host>/oauth/token for a fresh access token.
func RefreshToken(ctx context.Context, client *http.Client, host *url.URL, clientID, refreshToken string) (*Token, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return nil, errors.New("oauth refresh token is empty")
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refreshToken},
	}
	tok, err := postTokenForm(ctx, client, host, form)
	if err != nil {
		return nil, err
	}
	if tok.RefreshToken == "" {
		tok.RefreshToken = refreshToken
	}
	return tok, nil
}

func postTokenForm(ctx context.Context, client *http.Client, host *url.URL, form url.Values) (*Token, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if host == nil || host.Scheme == "" || host.Host == "" {
		return nil, errors.New("oauth host URL is required")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, TokenURL(host).String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	now := time.Now().UTC()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var parsed tokenResponse
	_ = json.Unmarshal(body, &parsed)

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if parsed.Error != "" {
			if parsed.ErrorDescription != "" {
				return nil, fmt.Errorf("oauth token request failed (%d): %s: %s", resp.StatusCode, parsed.Error, parsed.ErrorDescription)
			}
			return nil, fmt.Errorf("oauth token request failed (%d): %s", resp.StatusCode, parsed.Error)
		}
		return nil, fmt.Errorf("oauth token request failed (%d)", resp.StatusCode)
	}

	if parsed.AccessToken == "" {
		return nil, errors.New("oauth token response missing access_token")
	}

	tok := &Token{
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
		TokenType:    parsed.TokenType,
		Scope:        parsed.Scope,
	}
	if parsed.ExpiresIn > 0 {
		tok.ExpiresAt = now.Add(time.Duration(parsed.ExpiresIn) * time.Second).UTC()
	}
	return tok, nil
}

func listenLoopback(redirectPort int, redirectURI string) (net.Listener, string, string, error) {
	if redirectURI != "" {
		u, err := url.Parse(redirectURI)
		if err != nil {
			return nil, "", "", fmt.Errorf("invalid redirect URI %q: %w", redirectURI, err)
		}
		if strings.ToLower(u.Scheme) != "http" {
			return nil, "", "", fmt.Errorf("redirect URI %q must use http for loopback callback", redirectURI)
		}
		hostname := strings.ToLower(u.Hostname())
		if hostname != "127.0.0.1" && hostname != "localhost" && hostname != "::1" {
			return nil, "", "", fmt.Errorf("redirect URI %q must use a loopback host (127.0.0.1, localhost, or ::1)", redirectURI)
		}
		if u.Port() == "" {
			return nil, "", "", fmt.Errorf("redirect URI %q must specify a port", redirectURI)
		}
		ln, err := net.Listen("tcp", u.Host)
		if err != nil {
			return nil, "", "", fmt.Errorf("could not listen on %s: %w", u.Host, err)
		}
		effectiveURI := redirectURI
		if u.Port() == "0" {
			actualPort := ln.Addr().(*net.TCPAddr).Port
			u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(actualPort))
			effectiveURI = u.String()
		}
		callbackPath := u.Path
		if callbackPath == "" {
			callbackPath = "/"
		}
		return ln, effectiveURI, callbackPath, nil
	}

	if redirectPort < 0 || redirectPort > 65535 {
		return nil, "", "", fmt.Errorf("invalid redirect port %d: must be between 0 and 65535", redirectPort)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", redirectPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", "", fmt.Errorf("could not listen on %s (use --redirect-port to choose another port): %w", addr, err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	effectiveURI := fmt.Sprintf("http://127.0.0.1:%d%s", actualPort, defaultCallbackPath)
	return ln, effectiveURI, defaultCallbackPath, nil
}

func writeCallbackHTML(w http.ResponseWriter, status int, title, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(
		w,
		"<!doctype html><html><head><meta charset=\"utf-8\"><title>%s</title></head><body><h1>%s</h1><p>%s</p></body></html>",
		html.EscapeString(title),
		html.EscapeString(title),
		html.EscapeString(message),
	)
}
