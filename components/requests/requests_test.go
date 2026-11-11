package requests_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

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
