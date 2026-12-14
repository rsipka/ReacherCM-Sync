package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// webAppPolicy keeps the web app to its own origin. WebAssembly needs
// 'wasm-unsafe-eval'; the Sync API and the Reacher Link hub are on the
// same origin, so 'self' covers their requests and WebSockets.
const webAppPolicy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; " +
	"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

// runWebApp serves the Reacher CM web app's files under /web/. It holds no
// secrets and needs no database: the app signs in to the Sync server and
// opens vaults in the browser. Unless WEB_APP_RELEASE is off, it installs
// the signed web build from the app's GitHub releases into WEB_APP_DIR and
// keeps it up to date (see web_app_update.go).
func runWebApp() error {
	dir := env("WEB_APP_DIR", "/web")
	source, err := webAppSourceFromEnv(dir)
	if err != nil {
		return err
	}
	root := func() string { return dir }
	if source == nil {
		if _, err := os.Stat(path.Join(dir, "index.html")); err != nil {
			return fmt.Errorf("WEB_APP_DIR (%s) has no index.html; mount the Reacher CM web build there or set WEB_APP_RELEASE", dir)
		}
		log.Printf("web app: serving the build in %s (WEB_APP_RELEASE is off)", dir)
	} else {
		root = source.current
		if tag := source.installed(); tag != "" {
			log.Printf("web app: serving %s (channel %s)", tag, source.channel)
		} else {
			log.Printf("web app: no build installed yet (channel %s)", source.channel)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if source != nil {
		go source.keepUpdated(ctx)
	}
	address := env("WEB_APP_ADDR", ":8082")
	server := &http.Server{Addr: address, Handler: webAppRootHandler(root), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	log.Printf("Reacher CM web app listening on %s", listener.Addr())
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(stop)
	}
}

func webAppHandler(dir string) http.Handler {
	return webAppRootHandler(func() string { return dir })
}

// webAppRootHandler serves the build in root(), which changes when an
// update is installed; an empty root means none is installed yet.
func webAppRootHandler(root func() string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", webAppPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		switch r.URL.Path {
		case "/web/healthz":
			// Liveness: the process answers.
			w.WriteHeader(http.StatusNoContent)
			return
		case "/web/readyz":
			// Readiness: a build is installed and its entry page can be read.
			h.Set("Cache-Control", "no-store")
			if !webAppReady(root()) {
				http.Error(w, "no web build can be served", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rel, ok := strings.CutPrefix(r.URL.Path, "/web")
		if !ok || (rel != "" && !strings.HasPrefix(rel, "/")) {
			http.NotFound(w, r)
			return
		}
		if rel == "" {
			http.Redirect(w, r, "/web/", http.StatusMovedPermanently)
			return
		}
		dir := root()
		if dir == "" {
			h.Set("Cache-Control", "no-store")
			h.Set("Retry-After", "30")
			http.Error(w, "The Reacher CM web app is being installed. Try again in a minute.", http.StatusServiceUnavailable)
			return
		}
		clean := path.Clean(rel)
		// Until a file is open, answers (404s above all) must not be cached:
		// an asset missing during an update can appear a moment later.
		h.Set("Cache-Control", "no-store")
		if info, err := os.Stat(path.Join(dir, clean)); (err != nil || info.IsDir()) && strings.HasPrefix(clean, "/assets/") {
			// A page loaded before an update asks for its own build's files
			// later (the SSH engine, a language): serve them from the build
			// kept before this one.
			if older := olderWebAsset(dir, clean); older != "" {
				dir = older
			}
		}
		if info, err := os.Stat(path.Join(dir, clean)); err != nil || info.IsDir() {
			if path.Ext(clean) != "" && clean != "/" {
				http.NotFound(w, r)
				return
			}
			// App routes such as /web/oauth/callback are the single page.
			clean = "/index.html"
		}
		file, err := os.Open(path.Join(dir, clean))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		// Hashed build files (Vite's assets/) never change; everything else is checked each time.
		if strings.HasPrefix(clean, "/assets/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		http.ServeContent(w, r, path.Base(clean), info.ModTime(), file)
	})
}

// webAppReady reports whether dir holds a build whose index.html can be
// opened, so pages are served rather than answered with 503.
func webAppReady(dir string) bool {
	if dir == "" {
		return false
	}
	file, err := os.Open(path.Join(dir, "index.html"))
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	return err == nil && info.Mode().IsRegular()
}

// webAppHealthcheck is the container probe: it checks readiness, so Compose
// reports the service unhealthy while no build can be served.
func webAppHealthcheck() error {
	port := "8082"
	if _, p, err := net.SplitHostPort(env("WEB_APP_ADDR", ":8082")); err == nil && p != "" {
		port = p
	}
	client := http.Client{Timeout: 3 * time.Second}
	response, err := client.Get("http://127.0.0.1:" + port + "/web/readyz")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return errors.New("health check returned HTTP " + response.Status)
	}
	return nil
}

// olderWebAsset finds the other installed build that has the hashed file
// clean, when dir is one of the builds the updater keeps in releases/.
func olderWebAsset(dir, clean string) string {
	releases := filepath.Dir(dir)
	if filepath.Base(releases) != webReleasesFolder {
		return ""
	}
	entries, err := os.ReadDir(releases)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || !webTag.MatchString(name) || filepath.Join(releases, name) == dir {
			continue
		}
		other := filepath.Join(releases, name)
		if info, err := os.Stat(path.Join(other, clean)); err == nil && !info.IsDir() {
			return other
		}
	}
	return ""
}

// webAppEnabled tells the Sync server that the web app runs, so the
// portal links to it: WEB_APP_URL is set, or Compose starts the web
// service (COMPOSE_PROFILES holds web). WEB_APP_LINK=true|false decides
// instead, for setups that run it some other way.
func webAppEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("WEB_APP_LINK"))) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	}
	if os.Getenv("WEB_APP_URL") != "" {
		return true
	}
	for _, profile := range strings.FieldsFunc(os.Getenv("COMPOSE_PROFILES"), func(r rune) bool { return r == ',' || r == ' ' }) {
		if profile == "web" || profile == "*" {
			return true
		}
	}
	return false
}
