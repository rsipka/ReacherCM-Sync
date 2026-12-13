package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/buildinfo"
	"github.com/rsipka/ReacherCM-Sync/internal/link"
	"github.com/rsipka/ReacherCM-Sync/internal/portal"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

// logStart names the build a long-running service starts with, so its log
// shows which version ran. Short commands (healthcheck, setup) stay quiet.
func logStart(name string) {
	info := buildinfo.Read()
	log.Printf("%s %s (commit %s) starting", name, info.Version, info.ShortCommit())
}

func run(args []string) error {
	if len(args) == 0 {
		args = []string{"serve"}
	}
	if len(args) == 1 && args[0] == "healthcheck" {
		return healthcheck()
	}
	if len(args) == 1 && args[0] == "backup-worker" {
		logStart("Reacher CM Sync backup worker")
		return runBackupWorker()
	}
	if len(args) == 1 && args[0] == "link-hub" {
		logStart("Reacher Link hub")
		return runLinkHub()
	}
	if len(args) == 2 && args[0] == "link-hub" && args[1] == "healthcheck" {
		return linkHubHealthcheck()
	}
	if len(args) == 1 && args[0] == "web" {
		logStart("Reacher CM web app server")
		return runWebApp()
	}
	if len(args) == 2 && args[0] == "web" && args[1] == "healthcheck" {
		return webAppHealthcheck()
	}
	if len(args) == 2 && args[0] == "web" && (args[1] == "update" || args[1] == "status") {
		return runWebAppCommand(args[1])
	}
	var purpose, path, username string
	var adminAction string
	var resetMFA bool
	var lifetime time.Duration
	switch {
	case len(args) == 1 && args[0] == "serve":
		logStart("Reacher CM Sync")
	case len(args) == 1 && args[0] == "setup":
		purpose, path, lifetime = "setup", "/setup", 30*time.Minute
	case len(args) == 1 && args[0] == "invite":
		purpose, path, lifetime = "invite", "/register", 24*time.Hour
	case len(args) == 2 && args[0] == "reset-password":
		purpose, path, lifetime = "reset", "/reset-password", 30*time.Minute
		username = portal.Username(args[1])
	case len(args) == 2 && args[0] == "reset-two-factor":
		resetMFA, username = true, portal.Username(args[1])
	case len(args) == 3 && args[0] == "admin" && (args[1] == "grant" || args[1] == "revoke"):
		adminAction, username = args[1], portal.Username(args[2])
	default:
		return errors.New("usage: reachersync serve | setup | invite | reset-password USERNAME | reset-two-factor USERNAME | admin (grant|revoke) USERNAME | healthcheck | backup-worker | link-hub [healthcheck] | web [healthcheck | status | update]")
	}

	publicURL, err := publicOrigin(env("PUBLIC_URL", "http://localhost:8080"))
	if err != nil {
		return err
	}
	registration := env("REGISTRATION_MODE", "invite")
	if registration != "invite" && registration != "open" {
		return errors.New("REGISTRATION_MODE must be invite or open")
	}
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" && os.Getenv("PGHOST") == "" {
		return errors.New("set DATABASE_URL or PostgreSQL connection environment variables")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	startupContext, release := context.WithTimeout(ctx, 20*time.Second)
	defer release()
	s, err := store.Open(startupContext, databaseURL)
	if err != nil {
		return fmt.Errorf("database startup failed (%T); check the connection settings and schema", err)
	}
	defer s.Close()
	if resetMFA {
		return s.ResetBrowserMFA(startupContext, username)
	}
	if adminAction != "" {
		return s.SetServerAdmin(startupContext, username, adminAction == "grant")
	}
	if purpose != "" {
		token, err := s.IssueGrant(startupContext, purpose, username, lifetime)
		if err != nil {
			switch {
			case errors.Is(err, store.ErrSetup), errors.Is(err, store.ErrUninitialized), errors.Is(err, store.ErrAccount):
				return err
			default:
				return fmt.Errorf("could not issue %s token (%T)", purpose, err)
			}
		}
		link := *publicURL
		link.Path, link.Fragment = path, token
		fmt.Println(link.String())
		return nil
	}
	allowImmediateAccountDeletion, err := strconv.ParseBool(env("ALLOW_IMMEDIATE_ACCOUNT_DELETION", "false"))
	if err != nil {
		return errors.New("ALLOW_IMMEDIATE_ACCOUNT_DELETION must be true or false")
	}
	oidcEnabled, err := strconv.ParseBool(env("OIDC_ENABLED", "false"))
	if err != nil {
		return errors.New("OIDC_ENABLED must be true or false")
	}
	smtpEnabled, err := strconv.ParseBool(env("SMTP_ENABLED", "false"))
	if err != nil {
		return errors.New("SMTP_ENABLED must be true or false")
	}
	smtpPort, err := strconv.Atoi(env("SMTP_PORT", "587"))
	if err != nil || smtpPort < 1 || smtpPort > 65535 {
		return errors.New("SMTP_PORT must be between 1 and 65535")
	}
	smtpTLS := env("SMTP_TLS", "starttls")
	if smtpTLS != "starttls" && smtpTLS != "implicit" {
		return errors.New("SMTP_TLS must be starttls or implicit")
	}
	proxies, err := trustedProxyPrefixes(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		return err
	}
	defaults := portal.SettingsDefaults{
		TrustedProxies: proxies,
		Registration:   registration, OIDCEnabled: oidcEnabled,
		AllowImmediateAccountDeletion: allowImmediateAccountDeletion,
		BackupRoot:                    os.Getenv("BACKUP_ROOT"),
		OIDC: portal.OIDCConfig{
			Issuer: os.Getenv("OIDC_ISSUER"), Name: env("OIDC_NAME", "OpenID Connect"),
			ClientID: os.Getenv("OIDC_CLIENT_ID"), ClientSecret: os.Getenv("OIDC_CLIENT_SECRET"),
		},
		GoogleOIDC: portal.GoogleOIDCConfig{
			ClientID: os.Getenv("OIDC_GOOGLE_CLIENT_ID"), ClientSecret: os.Getenv("OIDC_GOOGLE_CLIENT_SECRET"),
		},
		AppleOIDC: portal.AppleOIDCConfig{
			ClientID: os.Getenv("OIDC_APPLE_CLIENT_ID"), TeamID: os.Getenv("OIDC_APPLE_TEAM_ID"),
			KeyID: os.Getenv("OIDC_APPLE_KEY_ID"), PrivateKeyFile: os.Getenv("OIDC_APPLE_PRIVATE_KEY_FILE"),
		},
		SMTP: portal.SMTPConfig{
			Enabled: smtpEnabled, Host: os.Getenv("SMTP_HOST"), Port: smtpPort, TLS: smtpTLS,
			From: os.Getenv("SMTP_FROM"), Username: os.Getenv("SMTP_USERNAME"), Password: os.Getenv("SMTP_PASSWORD"),
		},
	}
	key, err := settingsKey(os.Getenv("SETTINGS_KEY_FILE"))
	if err != nil {
		return err
	}
	if len(key) != 0 {
		if defaults.LinkPassKey, err = link.DerivePassKey(key); err != nil {
			return err
		}
	}
	if raw := os.Getenv("LINK_HUB_URL"); raw != "" {
		hub, err := linkHubURL(raw)
		if err != nil {
			return err
		}
		defaults.LinkHubURL = hub
	}
	if raw := os.Getenv("WEB_APP_URL"); raw != "" {
		web, err := serviceURL("WEB_APP_URL", "https://sync.example.com/web", raw)
		if err != nil {
			return err
		}
		defaults.WebAppURL = web
	}
	defaults.WebAppEnabled = webAppEnabled()
	if defaults.LinkAgentNetworks, err = linkAgentNetworks(); err != nil {
		return err
	}
	vaultMaxBytes := int64(portal.DefaultVaultMaxBytes)
	if raw := os.Getenv("VAULT_MAX_BYTES"); raw != "" {
		vaultMaxBytes, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || vaultMaxBytes < 1 || vaultMaxBytes > portal.MaxVaultBytes {
			return fmt.Errorf("VAULT_MAX_BYTES must be between 1 and %d", portal.MaxVaultBytes)
		}
	}
	defaults.ReleaseCheck = buildinfo.NewReleaseCheck(ctx, os.Getenv("REACHERSYNC_IMAGE_TAG"),
		os.Getenv("REACHERSYNC_GHCR_USERNAME"), os.Getenv("REACHERSYNC_GHCR_TOKEN"))
	handler, err := portal.NewWithSettings(startupContext, s, publicURL, vaultMaxBytes, defaults, key)
	if err != nil {
		return err
	}
	release()
	address := env("LISTEN_ADDR", ":8080")
	server := &http.Server{
		Addr: address, Handler: handler,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	go s.ListenSyncEvents(ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	log.Printf("Reacher CM Sync listening on %s", listener.Addr())
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(stop)
	}
}

func trustedProxyPrefixes(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var proxies []netip.Prefix
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimSpace(entry)
		if ip, err := netip.ParseAddr(entry); err == nil && ip.Zone() == "" {
			ip = ip.Unmap()
			proxies = append(proxies, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(entry)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid TRUSTED_PROXIES entry %q: use an IP address or a non-default IPv4 or IPv6 CIDR", entry)
		}
		proxies = append(proxies, prefix.Masked())
	}
	return proxies, nil
}

func publicOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("PUBLIC_URL must be an HTTP(S) origin without credentials, a path, query, or fragment")
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("PUBLIC_URL must use HTTPS outside loopback development")
		}
	}
	u.Path = ""
	return u, nil
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func healthcheck() error {
	client := http.Client{Timeout: 3 * time.Second}
	response, err := client.Get("http://127.0.0.1:8080/healthz")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("health check returned HTTP %d", response.StatusCode)
	}
	return nil
}
