package routes_test

import (
	"net/url"
	"testing"

	"github.com/opf/openproject-cli/components/routes"
	"github.com/opf/openproject-cli/models"
)

func initHost(t *testing.T) {
	t.Helper()
	host, err := url.Parse("https://op.example.com")
	if err != nil {
		t.Fatal(err)
	}
	routes.Init(host)
}

func TestProjectUrl_UsesIdentifierWhenPresent(t *testing.T) {
	initHost(t)

	got := routes.ProjectUrl(&models.Project{Id: 42, Identifier: "my-project"}).String()
	want := "https://op.example.com/projects/my-project"
	if got != want {
		t.Errorf("ProjectUrl = %q, want %q", got, want)
	}
}

// A project whose identifier is missing (older servers, minimal payloads) must
// still produce a working URL by falling back to the numeric id.
func TestProjectUrl_EmptyIdentifierFallsBackToId(t *testing.T) {
	initHost(t)

	got := routes.ProjectUrl(&models.Project{Id: 42, Identifier: ""}).String()
	want := "https://op.example.com/projects/42"
	if got != want {
		t.Errorf("ProjectUrl = %q, want %q", got, want)
	}
}

func TestUrls_KeepHostSubPath(t *testing.T) {
	for _, hostUrl := range []string{"https://op.example.com/openproject", "https://op.example.com/openproject/"} {
		host, err := url.Parse(hostUrl)
		if err != nil {
			t.Fatal(err)
		}
		routes.Init(host)

		gotProject := routes.ProjectUrl(&models.Project{Id: 42, Identifier: "my-project"}).String()
		if want := "https://op.example.com/openproject/projects/my-project"; gotProject != want {
			t.Errorf("host %q: ProjectUrl = %q, want %q", hostUrl, gotProject, want)
		}

		gotWorkPackage := routes.WorkPackageUrl(&models.WorkPackage{Id: 7, DisplayId: "7"}).String()
		if want := "https://op.example.com/openproject/wp/7"; gotWorkPackage != want {
			t.Errorf("host %q: WorkPackageUrl = %q, want %q", hostUrl, gotWorkPackage, want)
		}
	}
}

func TestWorkPackageUrl_WithoutSubPath(t *testing.T) {
	initHost(t)

	got := routes.WorkPackageUrl(&models.WorkPackage{Id: 7, DisplayId: "PROJ-7"}).String()
	want := "https://op.example.com/wp/PROJ-7"
	if got != want {
		t.Errorf("WorkPackageUrl = %q, want %q", got, want)
	}
}
