package portal

import (
	"bytes"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/buildinfo"
)

func TestAdminServerSettings(t *testing.T) {
	db, _ := testStore(t)
	origin, _ := url.Parse("http://localhost:8080")
	defaults := SettingsDefaults{
		Registration: "invite", OIDC: OIDCConfig{Name: "OpenID Connect"},
		SMTP: SMTPConfig{Port: 587, TLS: "starttls"},
	}
	const configuredRelease = "v9999.1.2"
	const releaseNotice = "Server release differs from deployment settings."
	defaults.ReleaseCheck = buildinfo.NewReleaseCheck(t.Context(), configuredRelease, "", "")
	key := bytes.Repeat([]byte{1}, 32)
	start := func() *httptest.Server {
		t.Helper()
		handler, err := NewWithSettings(t.Context(), db, origin, DefaultVaultMaxBytes, defaults, key)
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		return server
	}
	server := start()
	browser := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	admin, member, guest := browser(), browser(), browser()
	get := func(client *http.Client, path string, status int) string {
		t.Helper()
		response, err := client.Get(server.URL + path)
		return checkResponse(t, response, err, status)
	}
	post := func(client *http.Client, path string, form url.Values, status int, redirectTo ...string) string {
		t.Helper()
		response, err := client.PostForm(server.URL+path, form)
		body := checkResponse(t, response, err, status)
		if len(redirectTo) > 0 && response.Header.Get("Location") != redirectTo[0] {
			t.Fatalf("POST %s redirected to %q, want %q", path, response.Header.Get("Location"), redirectTo[0])
		}
		return body
	}
	csrf := func(body string) string {
		t.Helper()
		match := csrfField.FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatal("missing CSRF form field")
		}
		return match[1]
	}
	hash := hashPassword(testPassword)
	token, err := db.IssueGrant(t.Context(), "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(t.Context(), "owner", "owner@example.test", hash, "setup", token); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(t.Context(), "member", "", hash, "open", ""); err != nil {
		t.Fatal(err)
	}
	for client, username := range map[*http.Client]string{admin: "owner", member: "member"} {
		post(client, "/sign-in", url.Values{
			"csrf": {csrf(get(client, "/sign-in", http.StatusOK))}, "username": {username}, "password": {testPassword},
		}, http.StatusSeeOther)
		completeTestBrowserMFA(t, db, client, server.URL)
	}

	get(guest, "/admin/settings", http.StatusSeeOther)
	get(member, "/admin/settings", http.StatusForbidden)
	memberDevices := get(member, "/devices", http.StatusOK)
	if strings.Contains(memberDevices, "/admin/settings") || strings.Contains(memberDevices, releaseNotice) {
		t.Fatal("administrator settings or release notice shown to regular user")
	}
	if strings.Contains(get(guest, "/sign-in", http.StatusOK), releaseNotice) {
		t.Fatal("release notice shown to a signed-out visitor")
	}
	if body := get(admin, "/devices", http.StatusOK); !strings.Contains(body, releaseNotice) ||
		!strings.Contains(body, `href="/admin/settings/release"`) {
		t.Fatal("release notice or its settings link missing for administrator")
	}
	post(member, "/admin/settings/registration", nil, http.StatusForbidden)
	sections := []struct {
		path   string
		marker string
	}{
		{"/admin/settings/registration", `id="registration-mode"`},
		{"/admin/settings/oidc", `id="oidc-issuer"`},
		{"/admin/settings/smtp", `id="smtp-host"`},
		{backupsPath, `id="backup-schedule-title"`},
		{"/admin/settings/release", `id="server-release-title"`},
	}
	checkTab := func(body, activePath string) {
		t.Helper()
		_, afterStart, foundStart := strings.Cut(body, `aria-label="Settings sections"`)
		nav, content, foundEnd := strings.Cut(afterStart, "</nav>")
		if !foundStart || !foundEnd || strings.Contains(body, "Back to settings") {
			t.Fatal("missing shared settings tabs or found a standalone back link")
		}
		if strings.Count(nav, `aria-current="page"`) != 1 {
			t.Fatal("expected one active settings tab")
		}
		for _, section := range sections {
			link := `href="` + section.path + `"`
			isActive := section.path == activePath
			if !strings.Contains(nav, link) || strings.Contains(nav, link+` aria-current="page"`) != isActive {
				t.Fatalf("settings tab for %s is missing or has the wrong active state", section.path)
			}
			if strings.Contains(content, section.marker) != isActive {
				t.Fatalf("unexpected panel visibility for %s on %s", section.path, activePath)
			}
		}
	}
	defaultPage := get(admin, "/admin/settings", http.StatusOK)
	checkTab(defaultPage, "/admin/settings/registration")
	for _, section := range sections {
		checkTab(get(admin, section.path, http.StatusOK), section.path)
		get(member, section.path, http.StatusForbidden)
	}
	get(admin, "/admin/settings/unknown", http.StatusNotFound)
	if body := get(admin, "/admin/settings/release", http.StatusOK); !strings.Contains(body, "Configured image tag <code>"+configuredRelease+"</code>") {
		t.Fatal("administrator settings do not show the configured release")
	}
	settingsCSRF := csrf(defaultPage)
	form := func(revision int) url.Values {
		return url.Values{"csrf": {settingsCSRF}, "current_password": {testPassword}, "revision": {strconv.Itoa(revision)}}
	}
	registration := form(0)
	registration.Set("registration", "open")
	post(admin, "/admin/settings/registration", nil, http.StatusForbidden)
	registration.Set("current_password", newPassword)
	post(admin, "/admin/settings/registration", registration, http.StatusForbidden)
	registration.Set("current_password", testPassword)
	post(admin, "/admin/settings/registration", registration, http.StatusSeeOther, "/admin/settings/registration?saved=registration")
	if strings.Contains(get(guest, "/register", http.StatusOK), "name=\"token\"") {
		t.Fatal("open registration did not take effect")
	}
	checkTab(post(admin, "/admin/settings/registration", registration, http.StatusConflict), "/admin/settings/registration")

	oidc := form(1)
	oidc.Set("enabled", "on")
	oidc.Set("issuer", "http://example.test")
	oidc.Set("client_id", "test-client")
	oidc.Set("secret", "rejected-client-secret")
	checkTab(post(admin, "/admin/settings/oidc", oidc, http.StatusBadRequest), "/admin/settings/oidc")
	post(guest, "/oidc/sign-in", nil, http.StatusNotFound)

	checkTab(post(admin, "/admin/settings/test", form(1), http.StatusBadRequest), "/admin/settings/smtp")
	checkTab(post(admin, backupsPath+"/schedule", form(0), http.StatusBadRequest), backupsPath)

	mail := form(1)
	mail.Set("enabled", "on")
	mail.Set("host", "smtp.example.test")
	mail.Set("port", "465")
	mail.Set("tls", "implicit")
	mail.Set("from", "service@example.test")
	mail.Set("username", "relay-owner")
	mail.Set("secret", "smtp-secret-test-value")
	post(admin, "/admin/settings/smtp", mail, http.StatusSeeOther, "/admin/settings/smtp?saved=smtp")
	if body := post(admin, "/admin/settings/test", form(2), http.StatusBadRequest); !strings.Contains(body, "Verify your email address in Account to receive a test email.") {
		t.Fatal("SMTP test did not require a verified recipient")
	}
	revision, saved, err := db.ServerSettings(t.Context())
	if err != nil || revision != 2 || len(saved) == 0 || saved[0] != 1 || bytes.Contains(saved, []byte(mail.Get("secret"))) {
		t.Fatal("SMTP settings were not saved in an encrypted record")
	}
	// The same database and key must recover the running settings after restart.
	server = start()
	body := get(admin, "/admin/settings/smtp", http.StatusOK)
	if !strings.Contains(body, "smtp.example.test") || !strings.Contains(body, "A password is configured") || strings.Contains(body, mail.Get("secret")) {
		t.Fatal("settings did not recover after restart, or a credential was rendered")
	}
	mail.Set("revision", "2")
	mail.Set("host", "SMTP.EXAMPLE.TEST")
	mail.Set("from", "updated@example.test")
	mail.Set("secret", "")
	post(admin, "/admin/settings/smtp", mail, http.StatusSeeOther, "/admin/settings/smtp?saved=smtp")
	if body := get(admin, "/admin/settings/smtp", http.StatusOK); !strings.Contains(body, "updated@example.test") || !strings.Contains(body, "A password is configured") {
		t.Fatal("blank SMTP password did not preserve the configured password")
	}
	registration = form(3)
	registration.Set("action", "restore")
	post(admin, "/admin/settings/registration", registration, http.StatusSeeOther, "/admin/settings/registration?saved=registration")
	if !strings.Contains(get(guest, "/register", http.StatusOK), "name=\"token\"") {
		t.Fatal("deployment registration mode was not restored")
	}

	if err := db.SetServerAdmin(t.Context(), "owner", false); err != nil {
		t.Fatal(err)
	}
	post(admin, "/admin/settings/smtp", mail, http.StatusForbidden)
}

func TestSettingsSecretsFollowTheirEndpoint(t *testing.T) {
	secret := "existing-secret"
	settings := &serverSettings{defaults: SettingsDefaults{
		OIDC: OIDCConfig{Issuer: "https://identity.example.test", ClientID: "existing", ClientSecret: secret},
		SMTP: SMTPConfig{Host: "smtp.example.test", Port: 587, Username: "user", Password: secret},
	}}
	request := &http.Request{PostForm: url.Values{"issuer": {"https://another.example.test"}, "client_id": {"existing"}}}
	overrides, err := readSettingsForm(request, "oidc", settingsOverrides{
		OIDC: &oidcSettings{Issuer: "https://identity.example.test", ClientID: "existing", ClientSecret: &secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	request.PostForm = url.Values{"host": {"another.example.test"}, "port": {"587"}, "username": {"user"}}
	overrides, err = readSettingsForm(request, "smtp", overrides)
	if err != nil {
		t.Fatal(err)
	}
	current := settings.resolve(0, overrides)
	if current.oidcConfig.ClientSecret != "" || current.smtp.Password != "" {
		t.Fatal("existing credentials were reused at a different endpoint")
	}

	overrides.SMTP = &smtpSettings{Host: "smtp.example.test", Port: 587, Username: "user"}
	if current := settings.resolve(0, overrides); current.smtp.Password != secret {
		t.Fatal("environment credential was not inherited at the original endpoint")
	}
}

func TestSMTPBlankPassword(t *testing.T) {
	secret := "existing-secret"
	const host = "smtp.example.test"
	const username = "user"
	sources := []struct {
		name      string
		settings  serverSettings
		overrides settingsOverrides
	}{
		{name: "deployment", settings: serverSettings{defaults: SettingsDefaults{
			SMTP: SMTPConfig{Host: host, Port: 587, Username: username, Password: secret},
		}}},
		{name: "portal", overrides: settingsOverrides{
			SMTP: &smtpSettings{Host: host, Port: 587, Username: username, Password: &secret},
		}},
	}
	for _, tc := range []struct {
		name, host, port, username, clear, want string
	}{
		{name: "unchanged", host: host, port: "587", username: username, want: secret},
		{name: "same host with different case", host: "SMTP.Example.Test", port: "587", username: username, want: secret},
		{name: "different host", host: "other.example.test", port: "587", username: username},
		{name: "different port", host: host, port: "465", username: username},
		{name: "different username", host: host, port: "587", username: "User"},
		{name: "clear password", host: host, port: "587", username: username, clear: "on"},
		{name: "unauthenticated relay", host: host, port: "587"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := &http.Request{PostForm: url.Values{
				"host": {tc.host}, "port": {tc.port}, "username": {tc.username}, "clear_secret": {tc.clear},
			}}
			for i := range sources {
				source := &sources[i]
				t.Run(source.name, func(t *testing.T) {
					overrides, err := readSettingsForm(request, "smtp", source.overrides)
					if err != nil {
						t.Fatal(err)
					}
					if source.settings.resolve(1, overrides).smtp.Password != tc.want {
						t.Fatal("resolved SMTP password did not match the expected behavior")
					}
				})
			}
		})
	}
}

func TestReleaseNoticeTemplate(t *testing.T) {
	for _, test := range []struct {
		name       string
		session    string
		admin      bool
		different  bool
		wantNotice bool
	}{
		{name: "signed out"},
		{name: "regular member", session: "member", different: true},
		{name: "administrator on configured release", session: "owner", admin: true},
		{name: "administrator with available build", session: "owner", admin: true, different: true, wantNotice: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			data := page{
				Session:     test.session,
				ServerAdmin: test.admin,
				Build:       buildinfo.Info{Version: "v1.2.3-dev.4", Commit: "running-commit"},
				Release: buildinfo.ReleaseStatus{
					Tag: "latest", Moving: true, Target: buildinfo.Info{Version: "v1.2.3-dev.5", Commit: "target-commit"},
					Different: test.different,
				},
			}
			if err := pages.ExecuteTemplate(&output, "layout", &data); err != nil {
				t.Fatal(err)
			}
			notice := strings.Contains(output.String(), "The <code>latest</code> tag points to")
			if strings.Contains(output.String(), "deployment is pinned") {
				t.Fatal("moving tag was displayed as a pin")
			}
			target := strings.Contains(output.String(), "v1.2.3-dev.5")
			if notice != test.wantNotice || target != test.wantNotice {
				t.Fatalf("notice visible: %t, target visible: %t, want both %t", notice, target, test.wantNotice)
			}
		})
	}
}
