package portal

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

type settingsPage struct {
	Revision         int64
	Registration     string
	OIDCEnabled      bool
	OIDCActive       bool
	OIDCIssuer       string
	OIDCName         string
	OIDCClientID     string
	OIDCHasSecret    bool
	GoogleOIDCActive bool
	AppleOIDCActive  bool
	SMTPEnabled      bool
	SMTPHost         string
	SMTPPort         int
	SMTPTLS          string
	SMTPFrom         string
	SMTPUsername     string
	SMTPHasSecret    bool
	CanSaveSecret    bool
	TestRecipient    string
}

func (p *Portal) adminSettings(w http.ResponseWriter, r *http.Request, account store.Account) {
	section := r.PathValue("section")
	if section == "" {
		section = "registration"
	}
	saved := r.URL.Query().Get("saved")
	var message string
	switch section {
	case "release":
	case "registration":
		if saved == section {
			message = "Registration settings saved."
		}
	case "oidc":
		if saved == section {
			message = "OpenID Connect settings saved."
		}
	case "smtp":
		switch saved {
		case "smtp":
			message = "SMTP settings saved."
		case "test":
			message = "The SMTP server accepted the test email."
		}
	default:
		http.NotFound(w, r)
		return
	}
	p.renderSettings(w, r, account, section, requestSettings(r), http.StatusOK, message, "")
}

func (p *Portal) renderSettings(w http.ResponseWriter, r *http.Request, account store.Account, section string, current *runtimeSettings, status int, message, issue string) {
	p.render(w, r, status, page{Title: "Settings", View: "admin-settings", SettingsSection: section, Session: account.Username, Message: message, Error: issue,
		Settings: &settingsPage{
			Revision: current.revision, Registration: current.registration,
			OIDCEnabled: current.oidcEnabled, OIDCActive: current.provider != nil,
			OIDCIssuer: current.oidcConfig.Issuer, OIDCName: current.oidcConfig.Name, OIDCClientID: current.oidcConfig.ClientID,
			OIDCHasSecret:    current.oidcConfig.ClientSecret != "",
			GoogleOIDCActive: current.oidcProvider(oidcGoogle) != nil,
			AppleOIDCActive:  current.oidcProvider(oidcApple) != nil,
			SMTPEnabled:      current.smtp.Enabled, SMTPHost: current.smtp.Host, SMTPPort: current.smtp.Port,
			SMTPTLS: current.smtp.TLS, SMTPFrom: current.smtp.From, SMTPUsername: current.smtp.Username,
			SMTPHasSecret: current.smtp.Password != "", CanSaveSecret: p.settings.key != nil, TestRecipient: account.Email,
		},
	})
}

func (p *Portal) changeServerSettings(w http.ResponseWriter, r *http.Request, account store.Account) {
	section := r.PathValue("section")
	switch section {
	case "registration", "oidc", "smtp", "test":
	default:
		http.NotFound(w, r)
		return
	}
	settingsSection := section
	if section == "test" {
		settingsSection = "smtp"
	}
	settingsURL := "/admin/settings/" + settingsSection
	current := requestSettings(r)
	hash, ok := p.confirmCurrentPassword(w, r, account, func() {
		p.renderSettings(w, r, account, settingsSection, current, http.StatusForbidden, "", "Enter your current password to change server settings or send a test email.")
	})
	if !ok {
		return
	}
	if section == "test" {
		if err := current.smtp.sendTest(r.Context(), account.Email); err != nil {
			p.renderSettings(w, r, account, settingsSection, current, http.StatusBadRequest, "", err.Error())
			return
		}
		redirect(w, r, settingsURL+"?saved=test")
		return
	}
	revision, err := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	if err != nil || revision != current.revision {
		p.settingsConflict(w, r, account, settingsSection)
		return
	}

	overrides, err := readSettingsForm(r, section, current.overrides)
	if err != nil {
		p.renderSettings(w, r, account, settingsSection, current, http.StatusBadRequest, "", err.Error())
		return
	}
	candidate := p.settings.resolve(revision+1, overrides)
	candidate.provider = current.provider
	candidate.namedOIDC = current.namedOIDC
	switch section {
	case "oidc":
		candidate.provider = nil
		if candidate.oidcEnabled {
			if current.provider != nil && candidate.oidcConfig == current.oidcConfig {
				candidate.provider = current.provider
			} else {
				ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
				candidate.provider, err = LoadOIDC(ctx, candidate.oidcConfig, p.publicURL)
				cancel()
			}
		}
	case "smtp":
		err = candidate.smtp.validate()
	}
	if err != nil {
		p.renderSettings(w, r, account, settingsSection, current, http.StatusBadRequest, "", err.Error())
		return
	}
	encoded, err := p.settings.encode(overrides)
	if err != nil {
		p.renderSettings(w, r, account, settingsSection, current, http.StatusBadRequest, "", err.Error())
		return
	}
	if err := p.saveServerSettings(r.Context(), account.ID, hash, revision, encoded, candidate); err != nil {
		switch {
		case errors.Is(err, store.ErrSettingsChanged):
			p.settingsConflict(w, r, account, settingsSection)
		case errors.Is(err, store.ErrServerAdmin):
			localizedError(w, r, "Server administrator access and current password required.", http.StatusForbidden)
		default:
			fail(w, err)
		}
		return
	}
	redirect(w, r, settingsURL+"?saved="+section)
}

func (p *Portal) saveServerSettings(ctx context.Context, accountID int64, hash string, revision int64, encoded []byte, candidate *runtimeSettings) error {
	p.settings.mu.Lock()
	defer p.settings.mu.Unlock()
	if err := p.store.SaveServerSettings(ctx, accountID, hash, revision, encoded); err != nil {
		return err
	}
	p.settings.current.Store(candidate)
	return nil
}

func (p *Portal) settingsConflict(w http.ResponseWriter, r *http.Request, account store.Account, section string) {
	p.renderSettings(w, r, account, section, p.settings.current.Load(), http.StatusConflict, "", "Server settings changed. Review the current values and try again.")
}

func readSettingsForm(r *http.Request, section string, overrides settingsOverrides) (settingsOverrides, error) {
	f := r.PostForm
	restore := f.Get("action") == "restore"
	switch section {
	case "registration":
		value := f.Get("registration")
		if !restore && value != "open" && value != "invite" {
			return overrides, errors.New("Choose a registration mode.")
		}
		overrides.Registration = value
		if restore {
			overrides.Registration = ""
		}
	case "oidc":
		if restore {
			overrides.OIDC = nil
			break
		}
		config := &oidcSettings{
			Enabled: f.Get("enabled") == "on", Issuer: strings.TrimSpace(f.Get("issuer")),
			Name: strings.TrimSpace(f.Get("name")), ClientID: strings.TrimSpace(f.Get("client_id")),
		}
		if config.Name == "" {
			config.Name = "OpenID Connect"
		}
		if len(config.Name) > 80 || len(config.Issuer) > 512 || len(config.ClientID) > 254 || len(f.Get("secret")) > 2048 {
			return overrides, errors.New("An OpenID Connect setting exceeds its maximum length.")
		}
		if previous := overrides.OIDC; previous != nil && previous.Issuer == config.Issuer && previous.ClientID == config.ClientID {
			config.ClientSecret = previous.ClientSecret
		}
		config.ClientSecret = settingsSecret(config.ClientSecret, f.Get("secret"), f.Get("clear_secret") == "on")
		overrides.OIDC = config
	case "smtp":
		if restore {
			overrides.SMTP = nil
			break
		}
		port, err := strconv.Atoi(f.Get("port"))
		if err != nil {
			return overrides, errors.New("Enter an SMTP port from 1 to 65535.")
		}
		config := &smtpSettings{
			Enabled: f.Get("enabled") == "on", Host: strings.TrimSpace(f.Get("host")), Port: port,
			TLS: f.Get("tls"), From: strings.TrimSpace(f.Get("from")), Username: strings.TrimSpace(f.Get("username")),
		}
		if previous := overrides.SMTP; previous != nil && config.matchesAccount(previous.Host, previous.Port, previous.Username) {
			config.Password = previous.Password
		}
		config.Password = settingsSecret(config.Password, f.Get("secret"), f.Get("clear_secret") == "on")
		overrides.SMTP = config
	}
	return overrides, nil
}

func settingsSecret(previous *string, replacement string, clear bool) *string {
	if clear {
		empty := ""
		return &empty
	}
	if replacement != "" {
		return &replacement
	}
	return previous
}

func (p *Portal) confirmCurrentPassword(w http.ResponseWriter, r *http.Request, account store.Account, wrongPassword func()) (string, bool) {
	if !p.parseForm(w, r) {
		return "", false
	}
	return p.confirmParsedCurrentPassword(w, r, account, wrongPassword)
}

func (p *Portal) confirmParsedCurrentPassword(w http.ResponseWriter, r *http.Request, account store.Account, wrongPassword func()) (string, bool) {
	if !p.allowPasswordWork(w, r, account.Username) {
		return "", false
	}
	_, hash, err := p.store.Credentials(r.Context(), account.Username)
	password := r.PostForm.Get("current_password")
	verified := err == nil && len(password) <= 1024 && verifyPassword(password, hash)
	<-p.passwordSlots
	if err != nil {
		fail(w, err)
		return "", false
	}
	if !verified {
		wrongPassword()
		return "", false
	}
	return hash, true
}
