package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

type testSigner struct {
	id   [8]byte
	priv ed25519.PrivateKey
	key  minisignKey
}

func newTestSigner(t *testing.T) testSigner {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var s testSigner
	_, _ = rand.Read(s.id[:])
	s.priv = priv
	raw := append(append([]byte("Ed"), s.id[:]...), pub...)
	s.key, err = parseMinisignKey("untrusted comment: test key\n" + base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// sign writes a prehashed minisign signature, base64-wrapped as Tauri does.
func (s testSigner) sign(message []byte) []byte {
	sum := blake2b.Sum512(message)
	sig := ed25519.Sign(s.priv, sum[:])
	trusted := "timestamp:1\tfile:reachercm-web.tar.gz"
	global := ed25519.Sign(s.priv, append(append([]byte{}, sig...), trusted...))
	text := "untrusted comment: signature\n" +
		base64.StdEncoding.EncodeToString(append(append([]byte("ED"), s.id[:]...), sig...)) + "\n" +
		"trusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(global) + "\n"
	return []byte(base64.StdEncoding.EncodeToString([]byte(text)))
}

func webTarball(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type fakeRelease struct {
	tag        string
	prerelease bool
	age        time.Duration
	archive    []byte
	signature  []byte
}

func fakeGitHub(t *testing.T, releases *[]fakeRelease) *httptest.Server {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		find := func(tag string) *fakeRelease {
			for i := range *releases {
				if (*releases)[i].tag == tag {
					return &(*releases)[i]
				}
			}
			return nil
		}
		describe := func(r fakeRelease) webRelease {
			out := webRelease{Tag: r.tag, Prerelease: r.prerelease, PublishedAt: time.Now().Add(-r.age)}
			out.Assets = append(out.Assets,
				struct {
					Name string `json:"name"`
					URL  string `json:"browser_download_url"`
				}{webAppAsset, server.URL + "/download/" + r.tag + "/a"},
				struct {
					Name string `json:"name"`
					URL  string `json:"browser_download_url"`
				}{webAppSignature, server.URL + "/download/" + r.tag + "/s"})
			return out
		}
		switch {
		case r.URL.Path == "/repos/o/app/releases":
			var list []webRelease
			for _, rel := range *releases {
				list = append(list, describe(rel))
			}
			_ = json.NewEncoder(w).Encode(list)
		case strings.HasPrefix(r.URL.Path, "/repos/o/app/releases/tags/"):
			rel := find(strings.TrimPrefix(r.URL.Path, "/repos/o/app/releases/tags/"))
			if rel == nil {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(describe(*rel))
		case strings.HasPrefix(r.URL.Path, "/download/"):
			parts := strings.Split(r.URL.Path, "/")
			rel := find(parts[2])
			if rel == nil {
				http.NotFound(w, r)
				return
			}
			if parts[3] == "a" {
				_, _ = w.Write(rel.archive)
			} else {
				_, _ = w.Write(rel.signature)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestWebAppUpdates(t *testing.T) {
	signer := newTestSigner(t)
	build := func(tag string) fakeRelease {
		archive := webTarball(t, map[string]string{"./index.html": "app " + tag, "./assets/a.js": "x", "./assets/" + tag + ".js": tag})
		return fakeRelease{tag: tag, archive: archive, signature: signer.sign(archive)}
	}
	stable := build("v1.0.0")
	stable.age = 3 * time.Hour
	dev := build("v1.1.0-dev.1")
	dev.prerelease, dev.age = true, 2*time.Hour
	nightly := build("v1.1.0-dev.1.nightly")
	// Not flagged as a pre-release, as an old nightly on GitHub is: the tag decides.
	nightly.age = time.Hour
	releases := []fakeRelease{nightly, dev, stable}
	github := fakeGitHub(t, &releases)

	ctx := context.Background()
	source := func(dir, channel string) *webAppSource {
		return &webAppSource{dir: dir, channel: channel, repo: "o/app", api: github.URL, key: signer.key, client: github.Client(), auto: true, every: time.Hour}
	}
	for channel, want := range map[string]string{"stable": "v1.0.0", "dev": "v1.1.0-dev.1", "nightly": "v1.1.0-dev.1.nightly", "v1.0.0": "v1.0.0"} {
		dir := t.TempDir()
		s := source(dir, channel)
		if s.current() != "" || webAppReady(s.current()) {
			t.Fatal("a build is served before one is installed")
		}
		tag, changed, err := s.update(ctx)
		if err != nil || !changed || tag != want {
			t.Fatalf("%s: got %s %v %v, want %s", channel, tag, changed, err, want)
		}
		s.checked = time.Time{}
		if !webAppReady(s.current()) {
			t.Fatalf("%s: installed build not ready", channel)
		}
		body, err := os.ReadFile(filepath.Join(s.current(), "index.html"))
		if err != nil || string(body) != "app "+want {
			t.Fatalf("%s: serving %q %v", channel, body, err)
		}
		if _, changed, err := s.update(ctx); err != nil || changed {
			t.Fatalf("%s: second check reinstalled (%v)", channel, err)
		}
	}

	// A newer stable is installed; the one before it is kept, older ones go.
	dir := t.TempDir()
	s := source(dir, "stable")
	for _, tag := range []string{"v1.0.1", "v1.0.2"} {
		next := build(tag)
		next.age = 0
		releases = append([]fakeRelease{next}, releases...)
		if got, changed, err := s.update(ctx); err != nil || !changed || got != tag {
			t.Fatalf("update to %s: %s %v %v", tag, got, changed, err)
		}
		releases[0].age = time.Minute // keep publish order stable for the next round
	}
	kept, _ := os.ReadDir(filepath.Join(dir, webReleasesFolder))
	if len(kept) != 2 || s.installed() != "v1.0.2" {
		t.Fatalf("kept %d builds, installed %s", len(kept), s.installed())
	}
	// A page opened before the update still gets its own build's files.
	s.checked = time.Time{}
	h := webAppRootHandler(s.current)
	for file, want := range map[string]int{"v1.0.2.js": http.StatusOK, "v1.0.1.js": http.StatusOK, "v1.0.0.js": http.StatusNotFound, "x.js": http.StatusNotFound} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/web/assets/"+file, nil))
		if rec.Code != want || (want == http.StatusOK && rec.Body.String() != strings.TrimSuffix(file, ".js")) {
			t.Fatalf("%s: HTTP %d %q, want %d", file, rec.Code, rec.Body.String(), want)
		}
	}

	// A build signed by another key, or tampered with, is refused and the
	// installed one stays.
	other := newTestSigner(t)
	forged := build("v1.0.3")
	forged.signature = other.sign(forged.archive)
	releases = append([]fakeRelease{forged}, releases...)
	if _, _, err := s.update(ctx); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("foreign signature: %v", err)
	}
	releases[0] = build("v1.0.3")
	releases[0].archive = webTarball(t, map[string]string{"index.html": "evil"})
	if _, _, err := s.update(ctx); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered archive: %v", err)
	}
	if s.installed() != "v1.0.2" {
		t.Fatalf("installed %s after refused updates", s.installed())
	}
}

func TestUnpackWebBuildRefusesUnsafeEntries(t *testing.T) {
	for _, name := range []string{"../escape", "/abs", "a/../../escape"} {
		if err := unpackWebBuild(webTarball(t, map[string]string{name: "x"}), t.TempDir()); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	_ = tw.Close()
	_ = gz.Close()
	if err := unpackWebBuild(buf.Bytes(), t.TempDir()); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestWebAppServesNothingBeforeInstall(t *testing.T) {
	h := webAppRootHandler(func() string { return "" })
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/web/", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("HTTP %d", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/web/healthz", nil))
	if w.Code != http.StatusNoContent {
		t.Fatalf("healthz HTTP %d", w.Code)
	}
	// The container probe asks readyz, so Compose shows the service unhealthy.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/web/readyz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz HTTP %d", w.Code)
	}
}
