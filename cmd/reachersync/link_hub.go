package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/link"
	"github.com/rsipka/ReacherCM-Sync/internal/portal"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

// runLinkHub serves the Reacher Link hub. It shares the database and the
// settings key with the server, but runs in its own container because its
// WebSocket connections stay open for as long as a session lasts.
func runLinkHub() error {
	logStarting("Reacher Link hub")
	path := os.Getenv("SETTINGS_KEY_FILE")
	if path == "" {
		return errors.New("the Reacher Link hub needs SETTINGS_KEY_FILE, the same file the server uses")
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("could not read SETTINGS_KEY_FILE; start the server once so it creates the key: %w", err)
	}
	passKey, err := link.DerivePassKey(key)
	if err != nil {
		return errors.New("SETTINGS_KEY_FILE must contain exactly 32 raw bytes")
	}
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" && os.Getenv("PGHOST") == "" {
		return errors.New("set DATABASE_URL or PostgreSQL connection environment variables")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	startup, release := context.WithTimeout(ctx, 20*time.Second)
	defer release()
	s, err := store.Open(startup, databaseURL)
	if err != nil {
		return fmt.Errorf("database startup failed (%T); check the connection settings and schema", err)
	}
	defer s.Close()
	release()
	hub := link.NewHub(portal.LinkHubAuthenticator(s), passKey.Public().(ed25519.PublicKey))
	if hub.AgentNetworks, err = linkAgentNetworks(); err != nil {
		return err
	}
	proxies, err := trustedProxyPrefixes(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		return err
	}
	hub.ClientAddress = func(r *http.Request) netip.Addr {
		addr, err := netip.ParseAddr(portal.ClientAddress(r, proxies))
		if err != nil {
			return netip.Addr{}
		}
		return addr
	}
	address := env("LINK_HUB_ADDR", ":8081")
	// No read or write timeouts: a connection lasts as long as its session.
	server := &http.Server{Addr: address, Handler: hub.Handler(), ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	log.Printf("Reacher Link hub listening on %s", listener.Addr())
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(stop)
		return server.Close()
	}
}

func linkHubHealthcheck() error {
	port := "8081"
	if _, p, err := net.SplitHostPort(env("LINK_HUB_ADDR", ":8081")); err == nil && p != "" {
		port = p
	}
	client := http.Client{Timeout: 3 * time.Second}
	response, err := client.Get("http://127.0.0.1:" + port + "/link/v1/healthz")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("health check returned HTTP %d", response.StatusCode)
	}
	return nil
}

// linkHubURL checks the public hub address agents and apps connect to.
func linkHubURL(raw string) (string, error) {
	return serviceURL("LINK_HUB_URL", "https://sync.example.com/link", raw)
}

// serviceURL checks a public address set in the environment variable name.
func serviceURL(name, example, raw string) (string, error) {
	u, err := url.Parse(strings.TrimSuffix(raw, "/"))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("%s must be an HTTP(S) URL without credentials, query, or fragment, such as %s", name, example)
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("%s must use HTTPS outside loopback development", name)
		}
	}
	return u.String(), nil
}

// linkAgentNetworks reads LINK_AGENT_NETWORKS, the addresses every agent must
// connect from. Each agent can narrow it further in the portal.
func linkAgentNetworks() ([]netip.Prefix, error) {
	networks, err := link.ParseNetworks(os.Getenv("LINK_AGENT_NETWORKS"))
	if err != nil {
		return nil, fmt.Errorf("invalid LINK_AGENT_NETWORKS: %w", err)
	}
	return networks, nil
}
