package portal

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestTOTPCode(t *testing.T) {
	// RFC 6238 SHA-1 vectors, truncated to the six digits used by the portal.
	for _, vector := range []struct {
		unix int64
		code string
	}{
		{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"},
		{1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"},
	} {
		if got := totpCode([]byte("12345678901234567890"), vector.unix/30); got != vector.code {
			t.Errorf("TOTP at %d = %s, want %s", vector.unix, got, vector.code)
		}
	}
}

func TestPortalMFA(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hash := hashPassword(testPassword)
	for _, account := range []struct{ username, purpose, grant string }{
		{"operator", "setup", setup}, {"member", "open", ""},
	} {
		if err := db.CreateAccount(ctx, account.username, account.username+"@example.test", hash, account.purpose, account.grant); err != nil {
			t.Fatal(err)
		}
	}
	origin, _ := url.Parse("http://localhost:8080")
	handler, err := NewWithSettings(ctx, db, origin, 1024, SettingsDefaults{Registration: "invite"}, bytes.Repeat([]byte{0x48}, 32))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	base, _ := url.Parse(server.URL)
	get := func(client *http.Client, path string, status int) string {
		t.Helper()
		res, err := client.Get(server.URL + path)
		return checkResponse(t, res, err, status)
	}
	post := func(client *http.Client, path string, values url.Values, status int) (string, string) {
		t.Helper()
		res, err := client.PostForm(server.URL+path, values)
		body := checkResponse(t, res, err, status)
		return body, res.Header.Get("Location")
	}
	csrf := func(client *http.Client, path string) string {
		t.Helper()
		match := csrfField.FindStringSubmatch(get(client, path, http.StatusOK))
		if len(match) != 2 {
			t.Fatal("missing CSRF token")
		}
		return match[1]
	}
	session := func(client *http.Client) string {
		t.Helper()
		for _, cookie := range client.Jar.Cookies(base) {
			if cookie.Name == "reachersync_session" {
				return cookie.Value
			}
		}
		t.Fatal("missing session cookie")
		return ""
	}
	signIn := func(client *http.Client, username, request, expected string) {
		t.Helper()
		_, next := post(client, "/sign-in", url.Values{"username": {username}, "password": {testPassword},
			"csrf": {csrf(client, "/sign-in")}, "request": {request}}, http.StatusSeeOther)
		if next != expected {
			t.Fatalf("sign-in redirect = %q, want %q", next, expected)
		}
	}
	verify := func(client *http.Client, method, code, recovery, request string, status int) (string, string) {
		t.Helper()
		return post(client, mfaPath+"/verify", url.Values{"csrf": {csrf(client, mfaPath)},
			"method": {method}, "code": {code}, "recovery": {recovery}, "request": {request}}, status)
	}

	accountSecurity := func(client *http.Client) string {
		t.Helper()
		account := get(client, "/account", http.StatusOK)
		if !strings.Contains(account, `href="/account/security">`) {
			t.Fatal("Account does not link to two-factor authentication settings")
		}
		body := get(client, mfaPath, http.StatusOK)
		if !strings.Contains(body, `href="/account/security" aria-current="page"`) {
			t.Fatal("two-factor authentication tab is not active")
		}
		return body
	}

	admin := deviceTestClient(t)
	desktopRequest := store.NewToken()
	signIn(admin, "operator", desktopRequest, withApproval(mfaPath, desktopRequest))
	if body := get(admin, withApproval(mfaPath, desktopRequest), http.StatusOK); strings.Contains(body, "Account settings sections") {
		t.Fatal("the sign-in challenge exposes the signed-in account settings")
	}
	partial := session(admin)
	adminState, err := db.BrowserMFA(ctx, partial)
	if err != nil || !adminState.NeedsEnrollment() {
		t.Fatalf("admin should need enrollment: %v", err)
	}
	get(admin, "/admin/users", http.StatusSeeOther)
	get(admin, "/api/v1/me", http.StatusUnauthorized)
	get(admin, "/api/v1/preferences", http.StatusUnauthorized)
	if _, err := db.StartMFAChallenge(ctx, partial, "email", adminState.Email, []byte("example")); !errors.Is(err, store.ErrAccount) {
		t.Fatalf("admin could enroll email: %v", err)
	}
	auth, err := db.BeginAuthorization(ctx, store.Authorization{RedirectURI: "http://127.0.0.1:8000/oauth/callback",
		State: "some-state", Challenge: store.NewToken(), Label: "Test device", Platform: "Linux"}, desktopRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.DecideAuthorization(ctx, auth, desktopRequest, partial, adminState.ID, true); !errors.Is(err, store.ErrSession) {
		t.Fatalf("incomplete session could approve a device: %v", err)
	}

	post(admin, mfaPath+"/start", url.Values{"method": {"totp"}}, http.StatusForbidden)
	post(admin, mfaPath+"/start", url.Values{"method": {"totp"}, "csrf": {csrf(admin, mfaPath)}}, http.StatusSeeOther)
	get(deviceTestClient(t), mfaPath+"/qr", http.StatusNotFound)
	res, err := admin.Get(server.URL + mfaPath + "/qr")
	body := checkResponse(t, res, err, http.StatusOK)
	if res.Header.Get("Content-Type") != "image/png" || res.Header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(body, "\x89PNG") {
		t.Fatal("missing private enrollment QR code")
	}
	key := regexp.MustCompile(`Setup key <code>([A-Z2-7]+)</code>`).FindStringSubmatch(get(admin, mfaPath, http.StatusOK))
	if len(key) != 2 {
		t.Fatal("missing manual setup key")
	}
	secret, err := totpEncoding.DecodeString(key[1])
	if err != nil {
		t.Fatal(err)
	}
	enrollmentStep := time.Now().Unix() / 30
	enrollmentCode := totpCode(secret, enrollmentStep)
	recoveryPage, _ := verify(admin, "totp", enrollmentCode, "", desktopRequest, http.StatusOK)
	recoveryCodes := regexp.MustCompile(`<li><code>([A-Za-z0-9_-]{43})</code></li>`).FindAllStringSubmatch(recoveryPage, -1)
	if len(recoveryCodes) != 8 || !strings.Contains(recoveryPage, approvalPath(desktopRequest)) {
		t.Fatal("enrollment did not return recovery codes and the desktop continuation")
	}
	if partial == session(admin) {
		t.Fatal("MFA did not rotate the session")
	}
	if _, err := db.Session(ctx, partial); !errors.Is(err, store.ErrAccount) {
		t.Fatalf("old session survived MFA: %v", err)
	}
	get(admin, "/admin/users", http.StatusOK)
	if body := accountSecurity(admin); !strings.Contains(body, "Remove or replace authenticator") {
		t.Fatal("administrator cannot manage the enrolled authenticator")
	}
	post(admin, mfaPath+"/remove", url.Values{"password": {newPassword}, "csrf": {csrf(admin, mfaPath)}}, http.StatusForbidden)

	nextBrowser := deviceTestClient(t)
	signIn(nextBrowser, "operator", desktopRequest, withApproval(mfaPath, desktopRequest))
	post(nextBrowser, mfaPath+"/remove", url.Values{"password": {testPassword}, "csrf": {csrf(nextBrowser, mfaPath)}}, http.StatusSeeOther)
	verify(nextBrowser, "totp", enrollmentCode, "", desktopRequest, http.StatusUnauthorized)
	_, next := verify(nextBrowser, "totp", recoveryCodes[0][1], "1", desktopRequest, http.StatusSeeOther)
	if next != approvalPath(desktopRequest) {
		t.Fatalf("recovery did not resume desktop approval: %s", next)
	}
	get(nextBrowser, "/api/v1/me", http.StatusOK)
	totpBrowser := deviceTestClient(t)
	signIn(totpBrowser, "operator", "", mfaPath)
	freshStep := max(time.Now().Unix()/30, enrollmentStep+1)
	verify(totpBrowser, "totp", totpCode(secret, freshStep), "", "", http.StatusSeeOther)
	get(totpBrowser, "/api/v1/me", http.StatusOK)
	replay := deviceTestClient(t)
	signIn(replay, "operator", "", mfaPath)
	verify(replay, "totp", recoveryCodes[0][1], "1", "", http.StatusUnauthorized)
	for range 5 {
		verify(replay, "totp", "invalid", "1", "", http.StatusUnauthorized)
	}
	// The rate limit is bound to the account, including fresh primary sessions.
	limit := deviceTestClient(t)
	signIn(limit, "operator", "", mfaPath)
	verify(limit, "totp", recoveryCodes[1][1], "1", "", http.StatusTooManyRequests)
	_, next = post(admin, mfaPath+"/remove", url.Values{"password": {testPassword}, "csrf": {csrf(admin, mfaPath)}}, http.StatusSeeOther)
	if next != "/sign-in?from=mfa-reset" {
		t.Fatalf("unexpected reset destination: %s", next)
	}
	if body := get(admin, next, http.StatusOK); !strings.Contains(body, "Sign in to set up a new authenticator app.") {
		t.Fatal("administrator was not told how to replace the authenticator")
	}
	for _, client := range []*http.Client{admin, nextBrowser, totpBrowser, limit} {
		get(client, "/api/v1/me", http.StatusUnauthorized)
	}
	signIn(replay, "operator", "", mfaPath)
	if state, err := db.BrowserMFA(ctx, session(replay)); err != nil || !state.NeedsEnrollment() || !state.ServerAdmin {
		t.Fatalf("administrator reset did not require new enrollment: %v", err)
	}
	get(replay, "/admin/users", http.StatusSeeOther)
	get(replay, "/api/v1/me", http.StatusUnauthorized)
	post(replay, mfaPath+"/start", url.Values{"method": {"totp"}, "csrf": {csrf(replay, mfaPath)}}, http.StatusSeeOther)
	replacementKey := regexp.MustCompile(`Setup key <code>([A-Z2-7]+)</code>`).FindStringSubmatch(get(replay, mfaPath, http.StatusOK))
	if len(replacementKey) != 2 || replacementKey[1] == key[1] {
		t.Fatal("replacement did not create a fresh setup key")
	}
	replacementSecret, err := totpEncoding.DecodeString(replacementKey[1])
	if err != nil {
		t.Fatal(err)
	}
	verify(replay, "totp", totpCode(replacementSecret, time.Now().Unix()/30), "", "", http.StatusOK)
	get(replay, "/admin/users", http.StatusOK)

	signIn(limit, "operator", "", mfaPath)
	verify(limit, "totp", recoveryCodes[1][1], "1", "", http.StatusUnauthorized)
	if err := db.ResetBrowserMFA(ctx, "operator"); err != nil {
		t.Fatal(err)
	}
	get(replay, "/api/v1/me", http.StatusUnauthorized)

	member := deviceTestClient(t)
	signIn(member, "member", "", "/devices")
	if body := get(member, "/devices", http.StatusOK); !strings.Contains(body, "Protect your account") {
		t.Fatal("member was not offered optional two-factor authentication")
	}
	if body := accountSecurity(member); !strings.Contains(body, "Set up authenticator app") || strings.Contains(body, "Send an email code") {
		t.Fatal("member did not see the available enrollment methods")
	}
	// Simulate receipt of a code in a TLS SMTP mailbox. The browser still has
	// to verify the challenge, and the challenge is bound to its own session.
	memberAccount, _, err := db.Credentials(ctx, "member")
	if err != nil {
		t.Fatal(err)
	}
	addressCode := store.NewToken()
	if err := db.BeginAccountEmailVerification(ctx, memberAccount.ID, testBrowserSession(t, db, memberAccount), "member@example.test", addressCode); err != nil {
		t.Fatal(err)
	}
	if err := db.VerifyAccountEmail(ctx, memberAccount.ID, addressCode); err != nil {
		t.Fatal(err)
	}
	const emailCode = "002746"
	simulateEmail := func(client *http.Client, code string) {
		t.Helper()
		token := session(client)
		if sent, err := db.StartMFAChallenge(ctx, token, "email", "member@example.test", emailCodeDigest(token, code)); !sent || err != nil {
			t.Fatalf("could not create email challenge: %v", err)
		}
	}
	simulateEmail(member, emailCode)
	verify(member, "email", "456789", "", "", http.StatusUnauthorized)
	verify(member, "email", emailCode, "", "", http.StatusOK)
	accountPageCSRF := csrf(member, "/account")
	post(member, "/account/email", url.Values{"csrf": {accountPageCSRF}, "email": {"updated@example.test"}}, http.StatusConflict)

	signIn(member, "member", "", mfaPath)
	get(member, "/api/v1/me", http.StatusUnauthorized)
	verify(member, "email", emailCode, "", "", http.StatusUnauthorized)
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `UPDATE accounts SET mfa_email_sent=now()-interval '2 minutes' WHERE username='member'`); err != nil {
		t.Fatal(err)
	}
	simulateEmail(member, "907231")
	verify(member, "email", "907231", "", "", http.StatusSeeOther)
	get(member, "/api/v1/me", http.StatusOK)
	post(member, mfaPath+"/remove", url.Values{"csrf": {csrf(member, mfaPath)}, "password": {testPassword}}, http.StatusSeeOther)
	signIn(member, "member", "", "/devices")
	get(member, "/api/v1/me", http.StatusOK)
}
