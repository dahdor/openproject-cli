package requests

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/opf/openproject-cli/components/errors"
	"github.com/opf/openproject-cli/components/oauth"
	"github.com/opf/openproject-cli/components/printer"
)

const refreshLeeway = 60 * time.Second

// OAuthConfig configures Bearer authentication and automatic token refresh.
type OAuthConfig struct {
	AccessToken  string
	RefreshToken string
	ClientID     string
	ExpiresAt    time.Time
	OnRefresh    func(accessToken, refreshToken string, expiresAt time.Time) error
}

var (
	authMu   sync.Mutex
	client   *http.Client
	host     *url.URL
	token    string
	isOAuth  bool
	oauthCfg OAuthConfig
	verbose  bool
)

type RequestData struct {
	ContentType string
	Body        io.Reader
}

func Init(hostUrl *url.URL, tokenValue string, verboseFlag bool) {
	authMu.Lock()
	defer authMu.Unlock()

	client = &http.Client{}
	host = hostUrl
	token = tokenValue
	isOAuth = false
	oauthCfg = OAuthConfig{}
	verbose = verboseFlag
}

func InitOAuth(hostUrl *url.URL, cfg OAuthConfig, verboseFlag bool) {
	authMu.Lock()
	defer authMu.Unlock()

	client = &http.Client{}
	host = hostUrl
	token = cfg.AccessToken
	isOAuth = true
	oauthCfg = cfg
	verbose = verboseFlag
}

func Get(path string, query *Query) (responseBody []byte, err error) {
	loadingFunc := func() ([]byte, error) { return Do("GET", path, query, nil) }

	return printer.WithSpinner(loadingFunc)
}

func Post(path string, requestData *RequestData) (responseBody []byte, err error) {
	loadingFunc := func() ([]byte, error) { return Do("POST", path, nil, requestData) }

	return printer.WithSpinner(loadingFunc)
}

func Patch(path string, requestBody *RequestData) (responseBody []byte, err error) {
	loadingFunc := func() ([]byte, error) { return Do("PATCH", path, nil, requestBody) }

	return printer.WithSpinner(loadingFunc)
}

func Do(method string, path string, query *Query, requestData *RequestData) (responseBody []byte, err error) {
	printer.Debug(verbose, "Building HTTP request:")
	printer.Debug(verbose, fmt.Sprintf("\twith Method: %s", method))
	printer.Debug(verbose, fmt.Sprintf("\twith Path: %s", path))
	printer.Debug(verbose, fmt.Sprintf("\twith Query: %+v", query))
	printer.Debug(verbose, fmt.Sprintf("\twith Body: %+v", requestData))

	if client == nil || hostUnitialised() {
		return nil, errors.Custom("Cannot execute requests without initializing request client first. Run `op login`")
	}

	refreshed := false
	if shouldRefreshProactively() {
		refreshed = true
		if err := refreshAccessToken(); err != nil {
			if isTokenExpired() {
				return nil, errors.Custom(fmt.Sprintf("failed to refresh OAuth token: %v", err))
			}
			printer.Debug(verbose, fmt.Sprintf("Proactive OAuth refresh failed, proceeding with current token: %v", err))
		}
	}

	requestUrl := *host
	requestUrl.Path = resolvePath(path)
	if query != nil {
		requestUrl.RawQuery = query.String()
	}

	var contentType string
	var body io.Reader
	var bufferedBody []byte
	if requestData != nil {
		contentType = requestData.ContentType
		if requestData.Body != nil {
			if canRefresh() && !refreshed {
				bufferedBody, err = io.ReadAll(requestData.Body)
				if err != nil {
					return nil, err
				}
				body = bytes.NewReader(bufferedBody)
			} else {
				body = requestData.Body
			}
		}
	}

	statusCode, response, err := executeRequest(method, requestUrl.String(), contentType, body)
	if err != nil {
		return nil, err
	}

	if statusCode == http.StatusUnauthorized && canRefresh() && !refreshed {
		if refreshErr := refreshAccessToken(); refreshErr == nil {
			var retryBody io.Reader
			if bufferedBody != nil {
				retryBody = bytes.NewReader(bufferedBody)
			}
			statusCode, response, err = executeRequest(method, requestUrl.String(), contentType, retryBody)
			if err != nil {
				return nil, err
			}
		} else {
			printer.Debug(verbose, fmt.Sprintf("OAuth token refresh after 401 failed: %v", refreshErr))
		}
	}

	if !isSuccess(statusCode) {
		return nil, errors.NewResponseError(statusCode, response)
	}

	return response, nil
}

func executeRequest(method, rawURL, contentType string, body io.Reader) (int, []byte, error) {
	request, err := http.NewRequest(strings.ToUpper(method), rawURL, body)
	if err != nil {
		return 0, nil, err
	}

	if contentType != "" {
		request.Header.Add("Content-Type", contentType)
	}

	authMu.Lock()
	currentToken := token
	useOAuth := isOAuth
	authMu.Unlock()

	if len(currentToken) > 0 {
		if useOAuth {
			request.Header.Set("Authorization", "Bearer "+currentToken)
		} else {
			request.SetBasicAuth("apikey", currentToken)
		}
	}

	printer.Debug(verbose, fmt.Sprintf("Running HTTP request %s %s", request.Method, request.URL))

	resp, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}

	defer func() { _ = resp.Body.Close() }()
	response, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}

	printer.Debug(verbose, fmt.Sprintf("Received response:\n%s", response))
	return resp.StatusCode, response, nil
}

func canRefresh() bool {
	authMu.Lock()
	defer authMu.Unlock()
	return isOAuth && oauthCfg.RefreshToken != ""
}

func shouldRefreshProactively() bool {
	authMu.Lock()
	defer authMu.Unlock()
	return isOAuth && oauthCfg.RefreshToken != "" && !oauthCfg.ExpiresAt.IsZero() && time.Until(oauthCfg.ExpiresAt) <= refreshLeeway
}

func isTokenExpired() bool {
	authMu.Lock()
	defer authMu.Unlock()
	return !oauthCfg.ExpiresAt.IsZero() && !time.Now().Before(oauthCfg.ExpiresAt)
}

func refreshAccessToken() error {
	authMu.Lock()
	defer authMu.Unlock()

	if !isOAuth || oauthCfg.RefreshToken == "" {
		return nil
	}

	printer.Debug(verbose, "Refreshing OAuth access token ...")
	tok, err := oauth.RefreshToken(context.Background(), client, host, oauthCfg.ClientID, oauthCfg.RefreshToken)
	if err != nil {
		return err
	}

	token = tok.AccessToken
	oauthCfg.AccessToken = tok.AccessToken
	if tok.RefreshToken != "" {
		oauthCfg.RefreshToken = tok.RefreshToken
	}
	oauthCfg.ExpiresAt = tok.ExpiresAt

	if oauthCfg.OnRefresh != nil {
		if err := oauthCfg.OnRefresh(oauthCfg.AccessToken, oauthCfg.RefreshToken, oauthCfg.ExpiresAt); err != nil {
			printer.Warning(fmt.Sprintf("could not persist refreshed OAuth token: %s", err))
		}
	}
	return nil
}

// Probe performs a GET request and returns the raw response without treating
// non-2xx status codes as errors. Used for instance detection before authentication.
func Probe(path string) (statusCode int, header http.Header, body []byte, err error) {
	if client == nil || hostUnitialised() {
		return 0, nil, nil, errors.Custom("Cannot execute requests without initializing request client first. Run `op login`")
	}

	requestUrl := *host
	requestUrl.Path = resolvePath(path)

	request, err := http.NewRequest("GET", requestUrl.String(), nil)
	if err != nil {
		return 0, nil, nil, err
	}

	resp, err := client.Do(request)
	if err != nil {
		return 0, nil, nil, err
	}

	defer func() { _ = resp.Body.Close() }()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, err
	}

	return resp.StatusCode, resp.Header, responseBody, nil
}

// resolvePath returns the request path below the host. The CLI builds paths
// like /api/v3/projects without the host's base path, while hrefs taken from
// API responses already include it when the instance runs under a sub-path.
func resolvePath(path string) string {
	base := strings.TrimRight(host.Path, "/")
	if base != "" && (path == base || strings.HasPrefix(path, base+"/")) {
		return path
	}
	return base + path
}

func isSuccess(code int) bool {
	return code >= 200 && code <= 299
}

func hostUnitialised() bool {
	return len(host.Scheme) == 0 || len(host.Host) == 0
}
