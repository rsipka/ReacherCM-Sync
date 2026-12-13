package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebAppHandler(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html>app"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "a.js"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "reader.wasm"), []byte("\x00asm"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := webAppHandler(dir)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	for _, path := range []string{"/web/", "/web/oauth/callback", "/web/sessions/x"} {
		w := get(path)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "app") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatalf("%s: HTTP %d", path, w.Code)
		}
	}
	if w := get("/web/assets/a.js"); w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: HTTP %d %q", w.Code, w.Header().Get("Cache-Control"))
	}
	// Browsers compile WebAssembly while it streams only when it is served as such.
	if w := get("/web/assets/reader.wasm"); w.Header().Get("Content-Type") != "application/wasm" {
		t.Fatalf("wasm served as %q", w.Header().Get("Content-Type"))
	}
	if w := get("/web/../../etc/passwd"); strings.Contains(w.Body.String(), "root:") {
		t.Fatal("a file outside the web build was served")
	}
	for _, path := range []string{"/web/missing.js", "/other", "/webx"} {
		if w := get(path); w.Code == http.StatusOK {
			t.Fatalf("%s served", path)
		}
	}
	if w := get("/web"); w.Code != http.StatusMovedPermanently {
		t.Fatalf("/web: HTTP %d", w.Code)
	}
}
