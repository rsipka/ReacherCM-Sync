package portal

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/buildinfo"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

type SettingsDefaults struct {
	Registration string
	OIDCEnabled  bool
	OIDC         OIDCConfig
	GoogleOIDC   GoogleOIDCConfig
	AppleOIDC    AppleOIDCConfig
	SMTP         SMTPConfig

	BackupRoot string

	// Deployment-only policies. Web settings cannot override them.
	ReleaseCheck                  *buildinfo.ReleaseCheck
	AllowImmediateAccountDeletion bool
	TrustedProxies                []netip.Prefix

	// Reacher Link: the key that signs connect passes, derived from the
	// settings key, and the public address of the hub. Link is off without a key.
	LinkPassKey ed25519.PrivateKey
	LinkHubURL  string
	WebAppURL   string
	// WebAppEnabled: the web app runs (WEB_APP_URL set, or the Compose
	// profile web), so the portal links to it.
	WebAppEnabled     bool
	LinkAgentNetworks []netip.Prefix
}

type oidcSettings struct {
	Enabled      bool
	Issuer       string
	Name         string
	ClientID     string
	ClientSecret *string
}

type smtpSettings struct {
	Enabled  bool
	Host     string
	Port     int
	TLS      string
	From     string
	Username string
	Password *string
}

func (s *smtpSettings) matchesAccount(host string, port int, username string) bool {
	// SMTP host names are ASCII and case-insensitive. Usernames are compared as entered.
	return s.Port == port && s.Username == username && len(s.Host) == len(host) && strings.EqualFold(s.Host, host)
}

type settingsOverrides struct {
	Registration string
	OIDC         *oidcSettings
	SMTP         *smtpSettings
}

type runtimeSettings struct {
	revision     int64
	overrides    settingsOverrides
	registration string
	oidcEnabled  bool
	oidcConfig   OIDCConfig
	provider     *OIDCProvider
	namedOIDC    [2]*OIDCProvider
	smtp         SMTPConfig
}

type serverSettings struct {
	defaults SettingsDefaults
	key      cipher.AEAD
	mu       sync.Mutex
	current  atomic.Pointer[runtimeSettings]
}

type settingsContextKey struct{}

func requestSettings(r *http.Request) *runtimeSettings {
	return r.Context().Value(settingsContextKey{}).(*runtimeSettings)
}

func NewWithSettings(ctx context.Context, s *store.Store, origin *url.URL, maxBytes int64, defaults SettingsDefaults, key []byte) (http.Handler, error) {
	settings := &serverSettings{defaults: defaults}
	if len(key) != 0 {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		settings.key, err = cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
	}
	revision, encoded, err := s.ServerSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not read server settings: %w", err)
	}
	overrides, err := settings.decode(encoded)
	if err != nil {
		return nil, err
	}
	current := settings.resolve(revision, overrides)
	var providers sync.WaitGroup
	load := func(name string, destination **OIDCProvider, loader func(context.Context) (*OIDCProvider, error)) {
		providers.Go(func() {
			discovery, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			provider, err := loader(discovery)
			if err != nil {
				slog.Warn("OIDC provider is unavailable. Local sign-in remains available.", "provider", name, "reason", err.Error())
				return
			}
			*destination = provider
		})
	}
	if current.oidcEnabled {
		load("custom", &current.provider, func(ctx context.Context) (*OIDCProvider, error) {
			return LoadOIDC(ctx, current.oidcConfig, origin)
		})
	}
	if defaults.GoogleOIDC != (GoogleOIDCConfig{}) {
		load("google", &current.namedOIDC[0], func(ctx context.Context) (*OIDCProvider, error) {
			return loadGoogleOIDC(ctx, defaults.GoogleOIDC, origin, nil)
		})
	}
	if defaults.AppleOIDC != (AppleOIDCConfig{}) {
		load("apple", &current.namedOIDC[1], func(ctx context.Context) (*OIDCProvider, error) {
			return loadAppleOIDC(ctx, defaults.AppleOIDC, origin, nil)
		})
	}
	providers.Wait()
	settings.current.Store(current)
	return newPortal(s, origin, maxBytes, settings), nil
}

func (s *serverSettings) resolve(revision int64, overrides settingsOverrides) *runtimeSettings {
	current := &runtimeSettings{
		revision: revision, overrides: overrides, registration: s.defaults.Registration,
		oidcEnabled: s.defaults.OIDCEnabled, oidcConfig: s.defaults.OIDC, smtp: s.defaults.SMTP,
	}
	if overrides.Registration != "" {
		current.registration = overrides.Registration
	}
	if oidc := overrides.OIDC; oidc != nil {
		current.oidcEnabled = oidc.Enabled
		current.oidcConfig.Issuer = oidc.Issuer
		current.oidcConfig.Name = oidc.Name
		current.oidcConfig.ClientID = oidc.ClientID
		if oidc.ClientSecret != nil {
			current.oidcConfig.ClientSecret = *oidc.ClientSecret
		} else if oidc.Issuer != s.defaults.OIDC.Issuer || oidc.ClientID != s.defaults.OIDC.ClientID {
			current.oidcConfig.ClientSecret = ""
		}
	}
	if smtp := overrides.SMTP; smtp != nil {
		current.smtp.Enabled = smtp.Enabled
		current.smtp.Host = smtp.Host
		current.smtp.Port = smtp.Port
		current.smtp.TLS = smtp.TLS
		current.smtp.From = smtp.From
		current.smtp.Username = smtp.Username
		if smtp.Password != nil {
			current.smtp.Password = *smtp.Password
		} else if !smtp.matchesAccount(s.defaults.SMTP.Host, s.defaults.SMTP.Port, s.defaults.SMTP.Username) {
			current.smtp.Password = ""
		}
	}
	return current
}

func (s *serverSettings) encode(overrides settingsOverrides) ([]byte, error) {
	encoded, err := json.Marshal(overrides)
	if err != nil {
		return nil, err
	}
	if s.key == nil {
		if (overrides.OIDC != nil && overrides.OIDC.ClientSecret != nil && *overrides.OIDC.ClientSecret != "") ||
			(overrides.SMTP != nil && overrides.SMTP.Password != nil && *overrides.SMTP.Password != "") {
			return nil, errors.New("Set SETTINGS_KEY_FILE on the server before saving credentials in the portal.")
		}
		return encoded, nil
	}
	return s.key.Seal([]byte{1}, nil, encoded, nil), nil
}

func (s *serverSettings) decode(encoded []byte) (settingsOverrides, error) {
	var overrides settingsOverrides
	if len(encoded) == 0 {
		return overrides, nil
	}
	if encoded[0] == 1 {
		if s.key == nil {
			return overrides, errors.New("set SETTINGS_KEY_FILE to read the encrypted server settings")
		}
		var err error
		encoded, err = s.key.Open(nil, nil, encoded[1:], nil)
		if err != nil {
			return overrides, errors.New("could not decrypt server settings with SETTINGS_KEY_FILE")
		}
	}
	if err := json.Unmarshal(encoded, &overrides); err != nil {
		return overrides, errors.New("could not decode saved server settings")
	}
	return overrides, nil
}
