package buildinfo

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReleaseStatus(t *testing.T) {
	running := Info{Version: "v1.2.3-dev.4", Commit: "old"}
	disabled := NewReleaseCheck(t.Context(), "", "", "")
	if status := disabled.Status(running); status != (ReleaseStatus{}) {
		t.Fatalf("disabled check returned %+v", status)
	}

	pin := NewReleaseCheck(t.Context(), running.Version, "", "")
	if status := pin.Status(running); status.Different || status.Unavailable || status.Target.Version != running.Version {
		t.Fatalf("matching pin returned %+v", status)
	}
	if status := pin.Status(Info{Version: "v2.0.0", Commit: "new"}); !status.Different || status.Target.Version != running.Version {
		t.Fatalf("older pinned release returned %+v", status)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel() // Supply registry results without starting network requests.
	for _, tag := range []string{"latest", "edge", "nightly"} {
		t.Run(tag, func(t *testing.T) {
			check := NewReleaseCheck(ctx, tag, "", "")
			if status := check.Status(running); !status.Moving || status.Different || status.Unavailable || status.Target.Version != "" {
				t.Fatalf("first check should be pending: %+v", status)
			}
			check.published.Store(&releaseResult{build: running})
			if status := check.Status(running); status.Different || status.Unavailable || status.Target != running {
				t.Fatalf("matching build returned %+v", status)
			}
			newBuild := Info{Version: running.Version, Commit: "new"}
			check.published.Store(&releaseResult{build: newBuild})
			if status := check.Status(running); !status.Different || status.Unavailable || status.Target != newBuild {
				t.Fatalf("updated commit returned %+v", status)
			}
			check.published.Store(&releaseResult{unavailable: true})
			if status := check.Status(running); status.Different || !status.Unavailable {
				t.Fatalf("failed lookup returned %+v", status)
			}
		})
	}
}

type registryTransport func(http.ResponseWriter, *http.Request)

func (transport registryTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response := httptest.NewRecorder()
	transport(response, request)
	return response.Result(), nil
}

func TestGHCRImageBuild(t *testing.T) {
	for _, test := range []struct {
		name         string
		tag          string
		index        bool
		private      bool
		unauthorized bool
	}{
		{name: "public stable manifest", tag: "latest"},
		{name: "public nightly manifest", tag: "nightly"},
		{name: "private prerelease index", tag: "edge", index: true, private: true},
		{name: "unauthorized", tag: "latest", unauthorized: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			const version = "v1.2.3-dev.5"
			const commit = "new-commit"
			config := "sha256:" + strings.Repeat("a", 64)
			manifest := "sha256:" + strings.Repeat("b", 64)
			repository := "/v2/" + syncRepository
			transport := registryTransport(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					username, password, authenticated := r.BasicAuth()
					if authenticated != test.private || (test.private && (username != "test-user" || password != "test-token")) {
						t.Error("unexpected registry credentials")
					}
					if r.URL.Query().Get("service") != "ghcr.io" || r.URL.Query().Get("scope") != "repository:"+syncRepository+":pull" {
						t.Error("incorrect registry token scope")
					}
					if test.unauthorized {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"token": "pull-token"})
					return
				}
				if r.Header.Get("Authorization") != "Bearer pull-token" {
					t.Error("registry lookup did not use the pull token")
				}
				if strings.Contains(r.URL.Path, "/manifests/") && r.Header.Get("Accept") != manifestTypes {
					t.Error("registry lookup did not accept registry and OCI manifests")
				}
				switch r.URL.Path {
				case repository + "/manifests/" + test.tag:
					if test.index {
						_, _ = w.Write([]byte(`{"manifests":[{"digest":"ignored","platform":{"os":"unknown","architecture":"unknown"}},{"digest":"` + manifest + `","platform":{"os":"linux","architecture":"amd64"}}]}`))
						return
					}
					fallthrough
				case repository + "/manifests/" + manifest:
					_, _ = w.Write([]byte(`{"config":{"digest":"` + config + `"}}`))
				case repository + "/blobs/" + config:
					_, _ = w.Write([]byte(`{"config":{"Labels":{"org.opencontainers.image.version":"` + version + `","org.opencontainers.image.revision":"` + commit + `"}}}`))
				default:
					t.Errorf("unexpected registry request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})

			lookup := ghcr{origin: "https://ghcr.io", client: &http.Client{Transport: transport}}
			if test.private {
				lookup.username, lookup.token = "test-user", "test-token"
			}
			build, err := lookup.imageBuild(t.Context(), test.tag)
			if test.unauthorized {
				if err == nil {
					t.Fatal("unauthorized lookup succeeded")
				}
				return
			}
			if want := (Info{Version: version, Commit: commit}); err != nil || build != want {
				t.Fatalf("image lookup returned %+v, %v, want %+v", build, err, want)
			}
		})
	}
}

func TestReleaseWatcherPublishesAndStops(t *testing.T) {
	check := &ReleaseCheck{tag: "edge"}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	check.watch(ctx, func(context.Context) (Info, error) {
		cancel()
		return Info{}, errors.New("registry unavailable")
	})
	if status := check.Status(Info{}); !status.Unavailable || status.Different {
		t.Fatalf("failed refresh returned %+v", status)
	}
}
