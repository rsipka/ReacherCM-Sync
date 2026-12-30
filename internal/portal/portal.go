package portal

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/rsipka/ReacherCM-Sync/internal/buildinfo"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

var pages = template.Must(template.New("portal").Funcs(template.FuncMap{
	"deviceTime": deviceTime, "bundleSize": bundleSize, "localizedVault": localizeVault,
	"emphasis": emphasis, "codeText": codeText, "portalLink": portalLink, "linkForm": linkForm, "linkStatus": linkStatus,
}).ParseFS(assets, "templates/*.html"))
var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,31}$`)
var serverBuild = buildinfo.Read()

const sessionLifetime = 12 * time.Hour
const pagePolicy = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

type Portal struct {
	passkeys                  *webauthn.WebAuthn
	settings                  *serverSettings
	bundleSlots               chan struct{}
	vaultMaxBytes             int64
	store                     *store.Store
	publicURL                 *url.URL
	dummyHash                 string
	passwordSlots             chan struct{}
	signInAttempts            attemptLimiter
	refreshAttempts           attemptLimiter
	pairingClaimAttempts      attemptLimiter
	mobileRedeemAttempts      attemptLimiter
	emailVerificationAttempts attemptLimiter
	mobileRedeemSlots         chan struct{}
	linkEnrollAttempts        attemptLimiter
}

type signedInAccountContextKey struct{}

type page struct {
	Build           buildinfo.Info
	Release         buildinfo.ReleaseStatus
	MFA             *mfaPage
	SuggestMFA      bool
	PasskeysEnabled bool
	// WebAppURL links to the web app when it runs.
	WebAppURL       string
	Passkeys        []store.Passkey
	SettingsSection string
	AccountSection  string
	Settings        *settingsPage
	Backups         *backupsPage
	OIDCProviders   []oidcProviderPage
	ServerAdmin     bool
	Users           []store.AdminUser
	ManagedUser     *store.AdminAccount
	UserQuery       string
	UserNext        string
	AdminLink       string
	AdminResetUser  string
	VaultMembers    []store.VaultMember
	VaultStatuses   []store.VaultStatus
	VaultHistory    store.VaultHistory
	RestoreSnapshot *store.VaultSnapshot
	VaultStatus     store.VaultStatus
	VaultDevices    []store.VaultDeviceStatus
	Organization    store.Organization
	OrgMembers      []store.OrganizationMember
	AuditEvents     []store.OrganizationAuditEvent
	AuditNext       int64
	// OrgSection names the open organization tab.
	OrgSection        string
	Pair              store.DevicePairing
	PairCode          string
	PairQR            template.URL
	InviteURL         string
	TitleName         string
	Title             string
	View              string
	CSRF              string
	Username          string
	Email             string
	VerifiedEmail     string
	PendingEmail      string
	EmailCodeActive   bool
	EmailCanSend      bool
	EmailMFAEnabled   bool
	ErrorArgs         []any
	Error             string
	Message           string
	Host              string
	Session           string
	TokenRequired     bool
	AllowRegistration bool
	AllowSetup        bool
	Request           string
	DeviceID          string
	DeviceLabel       string
	DevicePlatform    string
	Devices           []store.Device
	PublicURL         string

	OrganizationDirectory []store.OrganizationDirectoryEntry
	AdminOrganization     *store.AdminOrganization
	OrganizationQuery     string
	OrganizationNext      int

	Locale            string
	PortalLanguage    string
	Theme             string
	PreferenceGroups  []preferenceGroup
	EditorRevision    int64
	DevicePreferences *store.DevicePreferences

	Link *linkAgentsPage

	Messages *messagesPage
}

func Username(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func New(s *store.Store, publicURL *url.URL, registration string, vaultMaxBytes int64) http.Handler {
	return NewWithOIDC(s, publicURL, registration, vaultMaxBytes, nil)
}

func NewWithOIDC(s *store.Store, publicURL *url.URL, registration string, vaultMaxBytes int64, provider *OIDCProvider) http.Handler {
	settings := &serverSettings{defaults: SettingsDefaults{Registration: registration}}
	settings.current.Store(&runtimeSettings{registration: registration, provider: provider})
	return newPortal(s, publicURL, vaultMaxBytes, settings)
}

func newPortal(s *store.Store, publicURL *url.URL, vaultMaxBytes int64, settings *serverSettings) http.Handler {
	p := &Portal{
		store: s, publicURL: publicURL, settings: settings, passkeys: passkeyProvider(publicURL),
		bundleSlots: make(chan struct{}, 4), vaultMaxBytes: vaultMaxBytes,
		dummyHash: hashPassword(store.NewToken()), passwordSlots: make(chan struct{}, 4),
		mobileRedeemAttempts: attemptLimiter{perSource: 180}, mobileRedeemSlots: make(chan struct{}, 2),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", p.home)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Ping(r.Context()); err != nil {
			http.Error(w, "Database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("GET /static/", http.FileServerFS(assets))
	mux.HandleFunc("GET /setup", p.createAccountPage("setup"))
	mux.HandleFunc("POST /setup", p.createAccount("setup"))
	mux.HandleFunc("GET /register", p.createAccountPage("register"))
	mux.HandleFunc("POST /register", p.createAccount("register"))
	mux.HandleFunc("GET /sign-in", p.signInPage)
	mux.HandleFunc("POST /sign-in", p.signIn)
	mux.HandleFunc("POST /sign-out", p.signOut)
	mux.HandleFunc("POST /passkeys/sign-in/options", p.requirePasskeys(p.beginPasskeySignIn))
	mux.HandleFunc("POST /passkeys/sign-in/verify", p.requirePasskeys(p.finishPasskeySignIn))
	mux.HandleFunc("POST /account/passkeys/options", p.requirePasskeys(p.signedIn(p.beginPasskeyRegistration)))
	mux.HandleFunc("POST /account/passkeys/verify", p.requirePasskeys(p.signedIn(p.finishPasskeyRegistration)))
	mux.HandleFunc("POST /account/passkeys/remove", p.signedIn(p.removePasskey))
	mux.HandleFunc("POST /oidc/sign-in", whenOIDC(p.beginOIDCSignIn))
	mux.HandleFunc("GET /oidc/callback", whenOIDC(p.oidcCallback))
	mux.HandleFunc("POST /account/oidc/link", whenOIDC(p.signedIn(p.beginOIDCLink)))
	mux.HandleFunc("POST /account/oidc/unlink", whenOIDC(p.signedIn(p.unlinkOIDC)))
	mux.HandleFunc("POST /oidc/{provider}/sign-in", whenOIDC(p.beginOIDCSignIn))
	mux.HandleFunc("GET /oidc/{provider}/callback", whenOIDC(p.oidcCallback))
	mux.HandleFunc("POST /account/oidc/{provider}/link", whenOIDC(p.signedIn(p.beginOIDCLink)))
	mux.HandleFunc("POST /account/oidc/{provider}/unlink", whenOIDC(p.signedIn(p.unlinkOIDC)))
	mux.HandleFunc("GET /reset-password", p.resetPage)
	mux.HandleFunc("POST /reset-password", p.resetPassword)
	mux.HandleFunc("GET /devices", p.signedIn(p.devices))
	mux.HandleFunc("GET /devices/{id}/preferences", p.signedIn(p.redirectDevicePreferences))
	mux.HandleFunc("GET /vaults", p.signedIn(p.vaultStatusPage))
	mux.HandleFunc("GET /vaults/{id}/history", p.signedIn(p.vaultHistoryPage))
	mux.HandleFunc("GET /vaults/{id}/history/{snapshot}/restore", p.signedIn(p.vaultHistoryPage))
	mux.HandleFunc("POST /vaults/{id}/history/{snapshot}/restore", p.signedIn(p.requestVaultRestore))
	mux.HandleFunc("POST /vaults/{id}/history/cancel", p.signedIn(p.cancelVaultRestore))
	mux.HandleFunc("GET /vaults/organizations/{org}/{id}/history", p.signedIn(p.vaultHistoryPage))
	mux.HandleFunc("GET /vaults/organizations/{org}/{id}/history/{snapshot}/restore", p.signedIn(p.vaultHistoryPage))
	mux.HandleFunc("POST /vaults/organizations/{org}/{id}/history/{snapshot}/restore", p.signedIn(p.requestVaultRestore))
	mux.HandleFunc("POST /vaults/organizations/{org}/{id}/history/cancel", p.signedIn(p.cancelVaultRestore))
	mux.HandleFunc("GET /vaults/{id}/devices", p.signedIn(p.vaultDevicesPage))
	mux.HandleFunc("GET /vaults/organizations/{org}/{id}/devices", p.signedIn(p.vaultDevicesPage))
	mux.HandleFunc("GET /devices/add", p.signedIn(p.addDevice))
	mux.HandleFunc("POST /devices/add/pair", p.signedIn(p.beginPairing))
	mux.HandleFunc("GET /devices/add/pair/{id}", p.signedIn(p.viewPairing))
	mux.HandleFunc("POST /devices/add/pair/{id}", p.signedIn(p.decidePairing))
	mux.HandleFunc("POST /api/v1/device-pairing/{step}", p.mobilePairing)
	mux.HandleFunc("GET /devices/{id}/remove", p.signedIn(p.confirmRemove))
	mux.HandleFunc("POST /devices/{id}/rename", p.signedIn(p.renameDevice))
	mux.HandleFunc("POST /devices/{id}/remove", p.signedIn(p.removeDevice))
	mux.HandleFunc("GET /oauth/authorize", p.authorization)
	mux.HandleFunc("POST /oauth/authorize", p.signedIn(p.decideApproval))
	mux.HandleFunc("POST /oauth/token", p.token)
	mux.HandleFunc("POST /oauth/mobile/redeem", p.redeemMobileAuthorization)
	mux.HandleFunc("GET /api/v1/vault-device-links", p.vaultDeviceLinks)
	mux.HandleFunc("POST /api/v1/vault-device-links/{action}", p.vaultDeviceLinks)
	mux.HandleFunc("POST /oauth/revoke", p.revokeToken)
	mux.HandleFunc("GET /api/v1/devices", p.browserAPI(p.listDeviceAPI))
	mux.HandleFunc("PATCH /api/v1/devices/{id}", p.browserAPI(p.changeDeviceAPI))
	mux.HandleFunc("DELETE /api/v1/devices/{id}", p.browserAPI(p.changeDeviceAPI))
	mux.HandleFunc("GET /admin/settings", p.serverAdmin(p.adminSettings))
	mux.HandleFunc("GET /admin/settings/{section}", p.serverAdmin(p.adminSettings))
	mux.HandleFunc("GET "+backupsPath, p.serverAdmin(p.adminBackups))
	mux.HandleFunc("GET "+backupsPath+"/{id}/download", p.serverAdmin(p.downloadBackup))
	mux.HandleFunc("POST /admin/settings/backups/schedule", p.serverAdmin(p.saveBackupSchedule))
	mux.HandleFunc("POST /admin/settings/backups/run", p.serverAdmin(p.runBackupNow))
	mux.HandleFunc("POST /admin/settings/{section}", p.serverAdmin(p.changeServerSettings))
	mux.HandleFunc("GET /admin/organizations", p.serverAdmin(redirectLegacyOrganization))
	mux.HandleFunc("GET /admin/organizations/{org}", p.serverAdmin(redirectLegacyOrganization))
	mux.HandleFunc("POST /admin/organizations/{org}/{action}", p.serverAdmin(p.changeAdminOrganization))
	mux.HandleFunc("GET /admin/users", p.serverAdmin(p.adminUsers))
	mux.HandleFunc("GET /admin/users/{username}", p.serverAdmin(p.adminUser))
	mux.HandleFunc("POST /admin/users/{username}/access", p.serverAdmin(p.changeUserAccess))
	mux.HandleFunc("POST /admin/users/{username}/delete", p.serverAdmin(p.deleteAdminUser))
	mux.HandleFunc("POST /admin/users/invite", p.serverAdmin(p.issueAdminLink))
	mux.HandleFunc("POST /admin/users/{username}/reset", p.serverAdmin(p.issueAdminLink))
	mux.HandleFunc("POST /vaults/{id}/label", p.signedIn(p.updateVaultLabel))
	mux.HandleFunc("POST /vaults/organizations/{org}/{id}/label", p.signedIn(p.updateVaultLabel))
	mux.HandleFunc("POST /vaults/organizations/{org}/{id}/revoke", p.signedIn(p.revokeVaultMember))
	mux.HandleFunc("GET /account", p.signedIn(p.accountSettings("profile")))
	mux.HandleFunc("GET "+accountAppearancePath, p.signedIn(p.accountSettings("appearance")))
	mux.HandleFunc("GET "+accountSignInPath, p.signedIn(p.accountSettings("sign-in")))
	mux.HandleFunc("GET /account/preferences", p.signedIn(p.accountPreferences))
	mux.HandleFunc("POST /account/preferences/{key}", p.signedIn(p.saveAccountPreference))
	mux.HandleFunc("GET /account/security", p.showMFA)
	mux.HandleFunc("GET /account/security/qr", p.mfaQR)
	mux.HandleFunc("POST /account/security/start", p.beginMFA)
	mux.HandleFunc("POST /account/security/verify", p.verifyMFA)
	mux.HandleFunc("POST /account/security/remove", p.signedIn(p.removeMFA))
	mux.HandleFunc("POST /account/email", p.signedIn(p.changeEmail))
	mux.HandleFunc("POST /account/email/verify", p.signedIn(p.verifyEmail))
	mux.HandleFunc("GET /verify-email", p.verifyEmailLinkPage)
	mux.HandleFunc("POST /verify-email", p.verifyEmailLink)
	mux.HandleFunc("POST /account/theme", p.signedIn(p.changeTheme))
	mux.HandleFunc("POST /account/language", p.signedIn(p.changeLanguage))
	mux.HandleFunc("POST /account/password", p.signedIn(p.changePassword))
	mux.HandleFunc("GET /api/v1/me", p.me)
	mux.HandleFunc("GET /api/v1/events", p.syncEvents)
	mux.HandleFunc("GET /api/v1/device-vault-policy", p.deviceVaultPolicy)
	mux.HandleFunc("GET /organizations", p.signedIn(p.organizations))
	mux.HandleFunc("POST /organizations", p.signedIn(p.createOrganization))
	mux.HandleFunc("GET /organizations/{org}", p.signedIn(p.viewOrganization))
	mux.HandleFunc("GET /organizations/{org}/vaults", p.signedIn(p.organizationVaults))
	mux.HandleFunc("GET /organizations/{org}/invite", p.signedIn(p.organizationInvitePage))
	mux.HandleFunc("GET /organizations/{org}/admin", p.signedIn(p.organizationAdminPage))
	mux.HandleFunc("GET /organizations/{org}/audit", p.signedIn(p.organizationAudit))
	mux.HandleFunc("POST /organizations/{org}/invites", p.signedIn(p.issueOrganizationInvite))
	mux.HandleFunc("POST /organizations/{org}/members", p.signedIn(p.changeOrganizationMember))
	mux.HandleFunc("GET /organizations/{org}/link", p.signedIn(p.linkAgentsPage))
	mux.HandleFunc("GET /organizations/{org}/link/new", p.signedIn(p.newLinkAgentPage))
	mux.HandleFunc("GET /organizations/{org}/link/{id}", p.signedIn(p.linkAgentPage))
	mux.HandleFunc("POST /organizations/{org}/link", p.signedIn(p.addLinkAgent))
	mux.HandleFunc("POST /organizations/{org}/link/{id}/{action}", p.signedIn(p.changeLinkAgent))
	mux.HandleFunc("GET /organizations/{org}/messages", p.signedIn(p.organizationMessages))
	mux.HandleFunc("POST /organizations/{org}/messages", p.signedIn(p.postOrganizationMessage))
	mux.HandleFunc("POST /organizations/{org}/messages/{id}/remove", p.signedIn(p.removeOrganizationMessage))
	mux.HandleFunc("GET /api/v1/messages", p.listDeviceMessages)
	mux.HandleFunc("POST /api/v1/messages/{id}/seen", p.markDeviceMessageSeen)
	mux.HandleFunc("POST /api/v1/link/enroll", p.enrollLinkAgent)
	mux.HandleFunc("GET /api/v1/link/agent", p.linkAgentConfig)
	mux.HandleFunc("GET /api/v1/link/agents", p.listLinkAgents)
	mux.HandleFunc("POST /api/v1/link/passes", p.issueLinkPass)
	mux.HandleFunc("GET /organizations/join", p.joinOrganizationPage)
	mux.HandleFunc("POST /organizations/join", p.joinOrganization)
	mux.HandleFunc("GET /api/v1/organizations", p.listDeviceOrganizations)
	mux.HandleFunc("GET /api/v1/organizations/{org}/vaults", p.listSharedVaults)
	mux.HandleFunc("GET /api/v1/organizations/{org}/vaults/{id}/members", p.listSharedVaultGrants)
	mux.HandleFunc("GET /api/v1/organizations/{org}/vaults/{id}/rotation", p.getVaultRotation)
	mux.HandleFunc("PUT /api/v1/organizations/{org}/vaults/{id}/rotation", p.putVaultRotation)
	mux.HandleFunc("GET /api/v1/organizations/{org}/vaults/{id}/bundle", p.getVaultBundle)
	mux.HandleFunc("PUT /api/v1/organizations/{org}/vaults/{id}/bundle", p.putVaultBundle)
	mux.HandleFunc("POST /api/v1/organizations/{org}/vaults/{id}/applied", p.reportVaultApplied)
	mux.HandleFunc("PUT /api/v1/organizations/{org}/vaults/{id}/members/{username}", p.sharedVaultGrant)
	mux.HandleFunc("DELETE /api/v1/organizations/{org}/vaults/{id}/members/{username}", p.sharedVaultGrant)
	mux.HandleFunc("GET /api/v1/vaults", p.vaults)
	mux.HandleFunc("GET /api/v1/vaults/{id}/restore", p.getPendingVaultRestore)
	mux.HandleFunc("PUT /api/v1/vaults/{id}/restore", p.putPendingVaultRestore)
	mux.HandleFunc("GET /api/v1/organizations/{org}/vaults/{id}/restore", p.getPendingVaultRestore)
	mux.HandleFunc("PUT /api/v1/organizations/{org}/vaults/{id}/restore", p.putPendingVaultRestore)
	mux.HandleFunc("GET /api/v1/vaults/{id}/bundle", p.getVaultBundle)
	mux.HandleFunc("PUT /api/v1/vaults/{id}/bundle", p.putVaultBundle)
	mux.HandleFunc("GET /api/v1/vaults/{id}/terminal-history", p.getTerminalHistory)
	mux.HandleFunc("POST /api/v1/vaults/{id}/terminal-history", p.postTerminalHistory)
	mux.HandleFunc("POST /api/v1/vaults/{id}/applied", p.reportVaultApplied)
	mux.HandleFunc("PUT /api/v1/device/preferences", p.reportDevicePreferences)
	mux.HandleFunc("GET /api/v1/preferences", p.preferenceEndpoint)
	mux.HandleFunc("PATCH /api/v1/preferences", p.preferenceEndpoint)

	sameOrigin := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", pagePolicy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		sameOrigin.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), settingsContextKey{}, settings.current.Load())))
	})
}

func (p *Portal) home(w http.ResponseWriter, r *http.Request) {
	if _, err := p.currentAccount(r); err == nil {
		redirect(w, r, "/devices")
		return
	} else if !errors.Is(err, store.ErrAccount) {
		fail(w, err)
		return
	}
	ready, err := p.store.Initialized(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	if !ready {
		redirect(w, r, "/setup")
		return
	}
	redirect(w, r, "/sign-in")
}

func (p *Portal) cookieName(name string) string {
	if p.publicURL.Scheme == "https" {
		return "__Host-reachersync_" + name
	}
	return "reachersync_" + name
}

func (p *Portal) setCookie(w http.ResponseWriter, name, value string, lifetime time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: p.cookieName(name), Value: value, Path: "/", MaxAge: int(lifetime.Seconds()),
		HttpOnly: true, Secure: p.publicURL.Scheme == "https", SameSite: http.SameSiteLaxMode,
	})
}

func (p *Portal) cookie(r *http.Request, name string) string {
	c, err := r.Cookie(p.cookieName(name))
	if err != nil {
		return ""
	}
	return c.Value
}

func (p *Portal) render(w http.ResponseWriter, r *http.Request, status int, data page) {
	account, _ := r.Context().Value(signedInAccountContextKey{}).(store.Account)
	data.ServerAdmin = account.ServerAdmin
	if data.AccountSection == "profile" {
		data.VerifiedEmail = account.Email
		data.PendingEmail = account.PendingEmail
		data.EmailCodeActive = account.EmailCodeActive
		data.EmailMFAEnabled = account.MFAMethod == "email"
		smtp := requestSettings(r).smtp
		data.EmailCanSend = smtp.Enabled && smtp.validate() == nil
		if data.Email == "" {
			data.Email = account.PendingEmail
		}
	}
	data.SuggestMFA = data.View == "devices" && account.ID != 0 && account.MFAMethod == "" &&
		(p.settings.key != nil || requestSettings(r).smtp.Enabled && smtpMailbox(account.Email))
	data.Build = serverBuild
	if p.settings.defaults.WebAppEnabled {
		data.WebAppURL = p.webAppURL()
	}
	if data.ServerAdmin && data.Session != "" {
		data.Release = p.settings.defaults.ReleaseCheck.Status(data.Build)
	}
	if data.PortalLanguage == "" {
		data.PortalLanguage = account.PortalLanguage
	}
	data.Locale = resolveLanguage(data.PortalLanguage, browserLanguages(r))
	data.Theme = "system"
	if account.PortalTheme != "" {
		data.Theme = account.PortalTheme
	}
	switch {
	case p.passkeys != nil && data.View == "sign-in" && !data.AllowSetup:
		data.PasskeysEnabled = true
	case p.passkeys != nil && data.AccountSection == "sign-in" && account.ID != 0:
		data.PasskeysEnabled = true
		keys, err := p.store.Passkeys(r.Context(), account.ID, p.passkeys.Config.RPID)
		if err != nil {
			fail(w, err)
			return
		}
		data.Passkeys = keys
	}
	signIn := data.View == "sign-in" && !data.AllowSetup
	accountSignIn := data.AccountSection == "sign-in" && account.ID != 0
	if signIn || accountSignIn {
		var origins []string
		for _, provider := range requestSettings(r).oidcProviders() {
			view := oidcProviderPage{Kind: provider.kind, Name: provider.name}
			if accountSignIn {
				linked, err := p.store.OIDCLinked(r.Context(), account.ID, provider.issuer)
				if err != nil {
					fail(w, err)
					return
				}
				view.Linked = linked
			}
			data.OIDCProviders = append(data.OIDCProviders, view)
			if !view.Linked {
				origins = append(origins, provider.authorizationOrigin)
			}
		}
		// Chromium applies form-action to redirects from provider forms.
		if len(origins) != 0 {
			allowFormRedirect(w, strings.Join(origins, " "))
		}
	}
	data.Host = p.publicURL.Host
	data.PublicURL = p.publicURL.String()
	data.CSRF = p.cookie(r, "csrf")
	if !store.ValidToken(data.CSRF) {
		data.CSRF = store.NewToken()
		p.setCookie(w, "csrf", data.CSRF, sessionLifetime)
	}
	var output bytes.Buffer
	if err := pages.ExecuteTemplate(&output, "layout", &data); err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", data.Locale)
	w.Header().Add("Vary", "Accept-Language")
	w.WriteHeader(status)
	_, _ = output.WriteTo(w)
}

func (p *Portal) parseForm(w http.ResponseWriter, r *http.Request) bool {
	return p.parseLimitedForm(w, r, 8<<10)
}

func (p *Portal) parseLimitedForm(w http.ResponseWriter, r *http.Request, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseForm(); err != nil {
		localizedError(w, r, "Invalid form", http.StatusBadRequest)
		return false
	}
	if !p.validCSRF(r, r.PostForm.Get("csrf")) {
		localizedError(w, r, "Form expired. Reload the page and try again.", http.StatusForbidden)
		return false
	}
	return true
}

func (p *Portal) validCSRF(r *http.Request, submitted string) bool {
	token := p.cookie(r, "csrf")
	return store.ValidToken(token) && subtle.ConstantTimeCompare([]byte(token), []byte(submitted)) == 1
}

func (p *Portal) currentAccount(r *http.Request) (store.Account, error) {
	return p.store.Session(r.Context(), p.cookie(r, "session"))
}

func (p *Portal) signedIn(handler func(http.ResponseWriter, *http.Request, store.Account)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		account, err := p.currentAccount(r)
		if errors.Is(err, store.ErrAccount) {
			redirect(w, r, "/sign-in")
			return
		}
		if err != nil {
			fail(w, err)
			return
		}
		handler(w, r.WithContext(context.WithValue(r.Context(), signedInAccountContextKey{}, account)), account)
	}
}

func (p *Portal) serverAdmin(handler func(http.ResponseWriter, *http.Request, store.Account)) http.HandlerFunc {
	return p.signedIn(func(w http.ResponseWriter, r *http.Request, account store.Account) {
		if !account.ServerAdmin {
			localizedError(w, r, "Server administrator access required.", http.StatusForbidden)
			return
		}
		handler(w, r, account)
	})
}

// The destination must already be validated for this form.
func allowFormRedirect(w http.ResponseWriter, destination string) {
	w.Header().Set("Content-Security-Policy", strings.Replace(pagePolicy, "form-action 'self'", "form-action 'self' "+destination, 1))
}

func redirect(w http.ResponseWriter, r *http.Request, path string) {
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func fail(w http.ResponseWriter, err error) {
	// Database and request errors may contain connection or account data.
	slog.Error("Portal operation failed", "error_type", errorType(err))
	http.Error(w, "The service could not complete your request.", http.StatusServiceUnavailable)
}

func errorType(err error) string {
	var typed interface{ SQLState() string }
	if errors.As(err, &typed) {
		return typed.SQLState()
	}
	return "internal"
}

func (p *Portal) allowPasswordWork(w http.ResponseWriter, r *http.Request, username string) bool {
	if !p.allowAttempt(r, username) {
		w.Header().Set("Retry-After", "60")
		localizedError(w, r, "Too many requests. Try again shortly.", http.StatusTooManyRequests)
		return false
	}
	select {
	case p.passwordSlots <- struct{}{}:
		return true
	default:
		w.Header().Set("Retry-After", "1")
		localizedError(w, r, "The server is busy. Try again shortly.", http.StatusServiceUnavailable)
		return false
	}
}

func passwordError(password string) string {
	if len(password) > 1024 || len([]rune(password)) < 15 {
		return "Use a password of at least 15 characters and at most 1,024 bytes."
	}
	return ""
}
