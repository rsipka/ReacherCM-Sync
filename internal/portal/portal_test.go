package portal

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const testPassword = "test account initial password"
const newPassword = "test account replacement password"

var csrfField = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func TestPasswordVerification(t *testing.T) {
	hash := hashPassword(testPassword)
	if !verifyPassword(testPassword, hash) || verifyPassword(newPassword, hash) ||
		verifyPassword(testPassword, passwordPrefix+"invalid$invalid") {
		t.Fatal("password verification accepted the wrong input")
	}
	if hash == hashPassword(testPassword) {
		t.Fatal("each password hash must have a fresh salt")
	}
}

func TestOptionalEmailValidation(t *testing.T) {
	for _, email := range []string{"", "User+tag@example.com"} {
		if !validOptionalEmail(email) {
			t.Errorf("rejected %q", email)
		}
	}
	for _, email := range []string{
		"user", "Name <user@example.com>", "user@example.com, another@example.com",
		"user@example.com\n", "user@example.com (name)", strings.Repeat("x", 250) + "@example.com",
	} {
		if validOptionalEmail(email) {
			t.Errorf("accepted %q", email)
		}
	}
}

func TestAccountPortal(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	reopened, err := store.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("reapplying existing migrations: %v", err)
	}
	reopened.Close()
	publicURL, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, publicURL, "invite", DefaultVaultMaxBytes))
	t.Cleanup(server.Close)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}
	get := func(path string, status int) string {
		t.Helper()
		res, err := client.Get(server.URL + path)
		return checkResponse(t, res, err, status)
	}
	submit := func(path string, form url.Values, status int) string {
		t.Helper()
		res, err := client.PostForm(server.URL+path, form)
		return checkResponse(t, res, err, status)
	}
	token := func(purpose, username string, ttl time.Duration) string {
		t.Helper()
		value, err := db.IssueGrant(ctx, purpose, username, ttl)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	csrf := func(body string) string {
		t.Helper()
		parts := csrfField.FindStringSubmatch(body)
		if len(parts) != 2 {
			t.Fatal("the form has no CSRF field")
		}
		return parts[1]
	}
	credentials := func(body, username, password, token string) url.Values {
		t.Helper()
		return url.Values{"csrf": {csrf(body)}, "username": {username}, "password": {password}, "token": {token}}
	}

	get("/healthz", http.StatusNoContent)
	get("/", http.StatusSeeOther)
	get("/devices", http.StatusSeeOther)
	get(accountAppearancePath, http.StatusSeeOther)
	get(accountSignInPath, http.StatusSeeOther)
	get("/api/v1/me", http.StatusUnauthorized)
	get("/admin/users", http.StatusSeeOther)
	setup := get("/setup", http.StatusOK)
	get("/static/token.js", http.StatusOK)
	get("/static/portal.css", http.StatusOK)
	get("/static/portal-dark.css", http.StatusOK)
	expired := token("setup", "", -time.Minute)
	submit("/setup", credentials(setup, "owner", testPassword, expired), http.StatusBadRequest)
	valid := token("setup", "", time.Minute)
	submit("/setup", credentials(setup, "owner", testPassword, valid), http.StatusSeeOther)
	get("/setup", http.StatusSeeOther)
	if _, err := db.IssueGrant(ctx, "setup", "", time.Minute); !errors.Is(err, store.ErrSetup) {
		t.Fatalf("setup after bootstrap returned %v", err)
	}

	registration := get("/register", http.StatusOK)
	submit("/register", credentials(registration, "member", testPassword, ""), http.StatusBadRequest)
	invite := token("invite", "", time.Minute)
	submit("/register", credentials(registration, "owner", testPassword, invite), http.StatusConflict)
	memberRegistration := credentials(registration, "member", testPassword, invite)
	memberRegistration.Set("email", "invalid")
	submit("/register", memberRegistration, http.StatusBadRequest)
	memberRegistration.Set("email", "  User+tag@example.com  ")
	submit("/register", memberRegistration, http.StatusSeeOther)
	submit("/register", credentials(registration, "another", testPassword, invite), http.StatusBadRequest)

	signIn := get("/sign-in", http.StatusOK)
	const footer = `<footer class="portal-footer">`
	_, signInFooter, ok := strings.Cut(signIn, footer)
	if !ok || !strings.Contains(signInFooter, `href="`+serverBuild.SourceURL()+`"`) ||
		strings.Contains(signInFooter, `title="`+serverBuild.Commit+`"`) {
		t.Fatal("the signed-out footer must link to the source without displaying build metadata")
	}
	submit("/sign-in", url.Values{"username": {"owner"}, "password": {testPassword}}, http.StatusForbidden)
	foreign := credentials(signIn, "owner", testPassword, "")
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/sign-in", strings.NewReader(foreign.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://example.com")
	res, err := client.Do(request)
	checkResponse(t, res, err, http.StatusForbidden)
	submit("/sign-in", credentials(signIn, "owner", newPassword, ""), http.StatusUnauthorized)
	submit("/sign-in", credentials(signIn, "OWNER", testPassword, ""), http.StatusSeeOther)
	completeTestBrowserMFA(t, db, client, server.URL)
	devices := get("/devices", http.StatusOK)
	if !strings.Contains(devices, "No installations enrolled") {
		t.Fatal("the initial device state is missing")
	}
	if _, buildFooter, ok := strings.Cut(devices, footer); !ok ||
		!strings.Contains(html.UnescapeString(buildFooter), "Reacher CM Sync "+serverBuild.Version) ||
		!strings.Contains(buildFooter, `title="`+serverBuild.Commit+`">`+serverBuild.ShortCommit()+`</code>`) {
		t.Fatal("the signed-in portal footer is missing the server version or commit")
	}
	var me struct {
		Username string     `json:"username"`
		Server   serverInfo `json:"server"`
	}
	if err := json.Unmarshal([]byte(get("/api/v1/me", http.StatusOK)), &me); err != nil || me.Username != "owner" ||
		me.Server.Version != serverBuild.Version || !slices.Contains(me.Server.Features, "preferences") {
		t.Fatalf("unexpected account response: %+v", me)
	}

	if strings.Contains(get("/account", http.StatusOK), "User&#43;tag@example.com") {
		t.Fatal("another account's email was visible")
	}
	admin := get("/admin/users", http.StatusOK)
	if !strings.Contains(admin, "Server admin") || !strings.Contains(admin, "member") ||
		strings.Contains(admin, "User&#43;tag@example.com") || !strings.Contains(admin, "Personal vaults") || !strings.Contains(admin, "Shared vaults") {
		t.Fatal("admin directory exposed a pending email or omitted account roles or vault count columns")
	}
	adminCSRF := url.Values{"csrf": {csrf(admin)}}
	submit("/admin/users/invite", url.Values{}, http.StatusForbidden)
	const deviceResetHint = "Enrolled devices stay connected after a password reset."
	if body := submit("/admin/users/invite", adminCSRF, http.StatusOK); !strings.Contains(body, "/register#") || strings.Contains(body, deviceResetHint) {
		t.Fatal("invitation response did not match the invitation flow")
	}
	if body := submit("/admin/users/member/reset", adminCSRF, http.StatusOK); !strings.Contains(body, "/reset-password#") ||
		!strings.Contains(body, deviceResetHint) || !strings.Contains(body, `href="/admin/users/member">Account access</a>`) ||
		!strings.Contains(body, "Revoke all sessions and devices") {
		t.Fatal("password reset response omitted the reset link or device revocation guidance")
	}
	submit("/admin/users/owner/reset", adminCSRF, http.StatusNotFound)
	if body := get("/admin/users?q=does-not-exist", http.StatusOK); !strings.Contains(body, "No users match") {
		t.Fatal("admin user filter did not narrow the results")
	}
	submit("/sign-in", credentials(get("/sign-in", http.StatusOK), "member", testPassword, ""), http.StatusSeeOther)

	get("/admin/users", http.StatusForbidden)
	submit("/admin/users/invite", url.Values{"csrf": {csrf(get("/account", http.StatusOK))}}, http.StatusForbidden)
	if err := db.SetServerAdmin(ctx, "member", true); err != nil {
		t.Fatal(err)
	}
	get("/admin/users", http.StatusSeeOther)
	if err := db.SetServerAdmin(ctx, "member", false); err != nil {
		t.Fatal(err)
	}
	submit("/sign-in", credentials(get("/sign-in", http.StatusOK), "member", testPassword, ""), http.StatusSeeOther)
	get("/admin/users", http.StatusForbidden)
	memberAccount := get("/account", http.StatusOK)
	for _, tab := range []struct {
		path, section string
	}{
		{"/account", "profile"},
		{accountAppearancePath, "appearance"},
		{accountSignInPath, "sign-in"},
		{mfaPath, "security"},
	} {
		body := get(tab.path, http.StatusOK)
		_, nav, ok := strings.Cut(body, `<nav class="links" aria-label="Account settings sections">`)
		nav, _, closed := strings.Cut(nav, "</nav>")
		if !ok || !closed || strings.Count(nav, `aria-current="page"`) != 1 ||
			!strings.Contains(nav, `href="`+tab.path+`" aria-current="page"`) ||
			!strings.Contains(body, `<h1>Account Settings</h1>`) ||
			!strings.Contains(body, `id="account-`+tab.section+`-title"`) ||
			strings.Count(body, `aria-labelledby="account-`) != 1 {
			t.Fatalf("account settings page %s did not select and render its section", tab.path)
		}
	}
	if !strings.Contains(memberAccount, "Awaiting verification: <strong>User&#43;tag@example.com</strong>") {
		t.Fatal("registration email is missing from the account's verification form")
	}
	if !strings.Contains(memberAccount, `href="/static/portal-dark.css" media="(prefers-color-scheme: dark)"`) {
		t.Fatal("an account without a preference should follow the system theme")
	}
	noDevices := get("/account/preferences", http.StatusOK)
	if !strings.Contains(noDevices, "Enrolled devices will appear here") ||
		!strings.Contains(noDevices, `id="value-theme"`) || strings.Contains(noDevices, "Device to compare") {
		t.Fatal("accounts without devices should still have an account preference editor")
	}
	member, _, err := db.Credentials(ctx, "member")
	if err != nil {
		t.Fatal(err)
	}
	appTheme := "light"
	if _, conflict, err := db.PatchPreferences(ctx, store.PreferenceOwner{AccountID: member.ID}, 0, map[string]*string{"theme": &appTheme}); err != nil || conflict {
		t.Fatalf("could not set the synced app theme: conflict=%t, err=%v", conflict, err)
	}
	if body := get(accountAppearancePath, http.StatusOK); !strings.Contains(body, `<option value="system" selected>`) ||
		!strings.Contains(body, `href="/static/portal-dark.css" media="(prefers-color-scheme: dark)"`) {
		t.Fatal("saved app theme overrode the portal's System default")
	}
	submit("/account/theme", url.Values{"theme": {"dark"}}, http.StatusForbidden)
	themeForm := url.Values{"csrf": {csrf(memberAccount)}, "theme": {"custom"}}
	submit("/account/theme", themeForm, http.StatusBadRequest)
	themeForm.Set("theme", "dark")
	res, err = client.PostForm(server.URL+"/account/theme", themeForm)
	checkResponse(t, res, err, http.StatusSeeOther)
	if res.Header.Get("Location") != accountAppearancePath+"?saved=theme" {
		t.Fatal("saving the theme did not return to the Appearance tab")
	}
	if body := get("/devices", http.StatusOK); !strings.Contains(body, `<meta name="color-scheme" content="dark">`) ||
		!strings.Contains(body, `href="/static/portal-dark.css">`) {
		t.Fatal("the saved dark palette was not loaded across the portal")
	}
	var prefs store.Preferences
	if err := json.Unmarshal([]byte(get("/api/v1/preferences", http.StatusOK)), &prefs); err != nil ||
		prefs.Revision != 1 || prefs.Values["theme"] != "light" {
		t.Fatalf("setting the portal theme should preserve synced app preferences: %+v, %v", prefs, err)
	}
	themeForm.Set("theme", "light")
	submit("/account/theme", themeForm, http.StatusSeeOther)
	if body := get(accountAppearancePath, http.StatusOK); !strings.Contains(body, `<option value="light" selected>`) ||
		strings.Contains(body, `href="/static/portal-dark.css"`) {
		t.Fatal("the saved light palette was not loaded")
	}
	themeForm.Set("theme", "system")
	submit("/account/theme", themeForm, http.StatusSeeOther)
	if body := get(accountAppearancePath, http.StatusOK); !strings.Contains(body, `<option value="system" selected>`) {
		t.Fatal("the portal did not return to the System theme")
	}
	themeForm.Set("theme", "dark")
	submit("/account/theme", themeForm, http.StatusSeeOther)
	submit("/account/email", url.Values{"email": {"changed@example.com"}}, http.StatusForbidden)
	emailForm := url.Values{"csrf": {csrf(memberAccount)}, "email": {"Name <changed@example.com>"}}
	submit("/account/email", emailForm, http.StatusBadRequest)
	if !strings.Contains(get("/account", http.StatusOK), "User&#43;tag@example.com") {
		t.Fatal("invalid update modified the email")
	}
	emailForm.Set("email", " changed@example.com ")
	submit("/account/email", emailForm, http.StatusServiceUnavailable)
	if strings.Contains(get("/account", http.StatusOK), "changed@example.com") {
		t.Fatal("an address was changed while verification was unavailable")
	}
	code := store.NewToken()
	if err := db.BeginAccountEmailVerification(ctx, member.ID, testBrowserSession(t, db, member), "changed@example.com", code); err != nil {
		t.Fatal(err)
	}
	if body := get("/account", http.StatusOK); !strings.Contains(body, "Awaiting verification: <strong>changed@example.com</strong>") ||
		strings.Contains(body, "Verified address:") {
		t.Fatal("the pending address was shown as verified")
	}
	submit("/account/email/verify", url.Values{"code": {code}}, http.StatusForbidden)
	verifyForm := url.Values{"csrf": {csrf(memberAccount)}, "code": {store.NewToken()}}
	submit("/account/email/verify", verifyForm, http.StatusBadRequest)
	verifyForm.Set("code", code)
	submit("/account/email/verify", verifyForm, http.StatusSeeOther)
	if !strings.Contains(get("/account", http.StatusOK), "Verified address: <strong>changed@example.com</strong>") {
		t.Fatal("email was not verified")
	}
	submit("/account/email/verify", verifyForm, http.StatusBadRequest)
	if strings.Contains(get("/api/v1/me", http.StatusOK), "email") {
		t.Fatal("profile email appeared in the sync identity API")
	}
	emailForm.Set("remove", "1")
	emailForm.Set("current_password", testPassword)
	submit("/account/email", emailForm, http.StatusSeeOther)
	if strings.Contains(get("/account", http.StatusOK), "changed@example.com") {
		t.Fatal("email was not removed")
	}
	submit("/sign-in", credentials(get("/sign-in", http.StatusOK), "owner", testPassword, ""), http.StatusSeeOther)
	completeTestBrowserMFA(t, db, client, server.URL)

	if body := get("/account", http.StatusOK); !strings.Contains(body, `<meta name="color-scheme" content="light dark">`) {
		t.Fatal("the member's theme was applied to the owner's account")
	}
	const desktopCallback = "http://127.0.0.1:35671/oauth/callback"
	approveDesktop := func(username string) (code, challenge string) {
		t.Helper()
		account, _, err := db.Credentials(ctx, username)
		if err != nil {
			t.Fatal(err)
		}
		session := testBrowserSession(t, db, account)
		browser, challenge := store.NewToken(), store.NewToken()
		id, err := db.BeginAuthorization(ctx, store.Authorization{
			RedirectURI: desktopCallback, Challenge: challenge, Label: "Desktop", Platform: "Linux",
		}, browser)
		if err != nil {
			t.Fatal(err)
		}
		_, code, err = db.DecideAuthorization(ctx, id, browser, session, account.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		return code, challenge
	}
	deviceCode, deviceChallenge := approveDesktop("owner")
	device, err := db.ExchangeAuthorization(ctx, deviceCode, desktopCallback, deviceChallenge)
	if err != nil {
		t.Fatal(err)
	}
	pendingCode, pendingChallenge := approveDesktop("owner")
	memberCode, memberChallenge := approveDesktop("member")

	reset := token("reset", "owner", time.Minute)
	submit("/reset-password", credentials(get("/reset-password", http.StatusOK), "", newPassword, reset), http.StatusSeeOther)
	get("/api/v1/me", http.StatusUnauthorized)
	if _, err := db.ExchangeAuthorization(ctx, pendingCode, desktopCallback, pendingChallenge); !errors.Is(err, store.ErrGrant) {
		t.Fatalf("password reset left a desktop approval usable: %v", err)
	}
	if _, err := db.ExchangeAuthorization(ctx, memberCode, desktopCallback, memberChallenge); err != nil {
		t.Fatalf("password reset affected another account's approval: %v", err)
	}
	device, err = db.RefreshDevice(ctx, device.Refresh)
	if err != nil {
		t.Fatalf("password reset interrupted an already enrolled device: %v", err)
	}
	submit("/reset-password", credentials(get("/reset-password", http.StatusOK), "", testPassword, reset), http.StatusBadRequest)
	signIn = get("/sign-in", http.StatusOK)
	submit("/sign-in", credentials(signIn, "owner", testPassword, ""), http.StatusUnauthorized)
	submit("/sign-in", credentials(signIn, "owner", newPassword, ""), http.StatusSeeOther)
	completeTestBrowserMFA(t, db, client, server.URL)
	account := get(accountSignInPath, http.StatusOK)
	submit("/account/password", url.Values{
		"csrf": {csrf(account)}, "current_password": {testPassword}, "password": {testPassword},
	}, http.StatusForbidden)
	pendingCode, pendingChallenge = approveDesktop("owner")
	submit("/account/password", url.Values{
		"csrf": {csrf(account)}, "current_password": {newPassword}, "password": {testPassword},
	}, http.StatusSeeOther)
	get("/api/v1/me", http.StatusUnauthorized)
	if _, err := db.ExchangeAuthorization(ctx, pendingCode, desktopCallback, pendingChallenge); !errors.Is(err, store.ErrGrant) {
		t.Fatalf("password change left a desktop approval usable: %v", err)
	}
	if _, err := db.RefreshDevice(ctx, device.Refresh); err != nil {
		t.Fatalf("password change interrupted an already enrolled device: %v", err)
	}
	signIn = get("/sign-in", http.StatusOK)
	submit("/sign-in", credentials(signIn, "owner", testPassword, ""), http.StatusSeeOther)
	completeTestBrowserMFA(t, db, client, server.URL)
	submit("/sign-out", url.Values{"csrf": {csrf(get("/devices", http.StatusOK))}}, http.StatusSeeOther)
	get("/api/v1/me", http.StatusUnauthorized)
}

func testBrowserSession(t *testing.T, db *store.Store, account store.Account) string {
	t.Helper()
	_, hash, err := db.Credentials(t.Context(), account.Username)
	if err != nil {
		t.Fatal(err)
	}
	session, err := db.StartSession(t.Context(), account, hash, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if verified, changed := completeMFATestSession(t, db, session); changed {
		return verified
	}
	return session
}

// These helpers advance the factor for integration tests focused on other
// portal features. MFA-specific tests exercise the actual browser forms.
func completeTestBrowserMFA(t *testing.T, db *store.Store, client *http.Client, origin string) bool {
	t.Helper()
	base, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range client.Jar.Cookies(base) {
		if cookie.Name == "reachersync_session" || cookie.Name == "__Host-reachersync_session" {
			if token, changed := completeMFATestSession(t, db, cookie.Value); changed {
				client.Jar.SetCookies(base, []*http.Cookie{{Name: cookie.Name, Value: token, Path: "/"}})
				return true
			}
			return false
		}
	}
	t.Fatal("missing sign-in cookie")
	return false
}

func completeMFATestSession(t *testing.T, db *store.Store, session string) (string, bool) {
	t.Helper()
	ctx := t.Context()
	m, err := db.BrowserMFA(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if !m.NeedsEnrollment() && !m.NeedsVerification() {
		return session, false
	}
	if m.NeedsEnrollment() {
		if _, err := db.StartMFAChallenge(ctx, session, "totp", "", []byte("synthetic test secret")); err != nil {
			t.Fatal(err)
		}
	}
	token, err := db.FinishBrowserMFA(ctx, session, "totp", "", nil, func(state store.BrowserMFA) (int64, bool, error) {
		return state.LastStep + 1, true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return token, true
}

func testStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	databaseURL := os.Getenv("REACHERSYNC_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set REACHERSYNC_TEST_DATABASE_URL to run the Postgres integration test")
	}
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	schema := pgx.Identifier{"reacher_test_" + strings.ToLower(store.NewToken()[:16])}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	databaseURL = addSearchPath(t, databaseURL, schema)
	db, err := store.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db, databaseURL
}

func addSearchPath(t *testing.T, databaseURL, schema string) string {
	t.Helper()
	u, err := url.Parse(databaseURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Fatal("test database configuration must be a PostgreSQL URL")
	}
	query := u.Query()
	query.Set("search_path", schema)
	u.RawQuery = query.Encode()
	return u.String()
}

func checkResponse(t *testing.T, res *http.Response, err error, status int) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != status {
		t.Fatalf("%s %s returned %d, want %d: %s", res.Request.Method, res.Request.URL.Path, res.StatusCode, status, body)
	}
	return string(body)
}
