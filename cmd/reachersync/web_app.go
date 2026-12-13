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

// runWebApp serves the Reacher CM web app's files from WEB_APP_DIR under
// /web/. It holds no secrets and needs no database: the app signs in to the
// Sync server and opens vaults in the browser.
func runWebApp() error {
	dir := env("WEB_APP_DIR", "/web")
	if _, err := os.Stat(path.Join(dir, "index.html")); err != nil {
		return fmt.Errorf("WEB_APP_DIR (%s) has no index.html; mount the Reacher CM web build there", dir)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	address := env("WEB_APP_ADDR", ":8082")
	server := &http.Server{Addr: address, Handler: webAppHandler(dir), ReadHeaderTimeout: 5 * time.Second,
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
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", webAppPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if r.URL.Path == "/web/healthz" {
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
		clean := path.Clean(rel)
		// Hashed build files (Vite's assets/) never change; everything else is checked each time.
		if strings.HasPrefix(clean, "/assets/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-cache")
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
		http.ServeContent(w, r, path.Base(clean), info.ModTime(), file)
	})
}

func webAppHealthcheck() error {
	port := "8082"
	if _, p, err := net.SplitHostPort(env("WEB_APP_ADDR", ":8082")); err == nil && p != "" {
		port = p
	}
	client := http.Client{Timeout: 3 * time.Second}
	response, err := client.Get("http://127.0.0.1:" + port + "/web/healthz")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return errors.New("health check returned HTTP " + response.Status)
	}
	return nil
}
