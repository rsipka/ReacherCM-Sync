package portal

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestAdminAccountAccess(t *testing.T) {
	db, _ := testStore(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	expect := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	must(err)
	hash := hashPassword(testPassword)
	must(db.CreateAccount(ctx, "owner", "", hash, "setup", setup))
	must(db.CreateAccount(ctx, "member", "", hash, "open", ""))

	origin, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, origin, "invite", 1024))
	t.Cleanup(server.Close)
	admin, member := deviceTestClient(t), deviceTestClient(t)
	get := func(client *http.Client, path string, status int) string {
		t.Helper()
		res, err := client.Get(server.URL + path)
		return checkResponse(t, res, err, status)
	}
	csrf := func(body string) string {
		t.Helper()
		match := csrfField.FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatal("missing CSRF token")
		}
		return match[1]
	}
	post := func(client *http.Client, path string, form url.Values, status int) {
		t.Helper()
		res, err := client.PostForm(server.URL+path, form)
		checkResponse(t, res, err, status)
	}
	signIn := func(client *http.Client, username string, status int) {
		t.Helper()
		post(client, "/sign-in", url.Values{
			"csrf": {csrf(get(client, "/sign-in", http.StatusOK))}, "username": {username}, "password": {testPassword},
		}, status)
	}
	signIn(admin, "owner", http.StatusSeeOther)
	signIn(member, "member", http.StatusSeeOther)
	account, _, err := db.Credentials(ctx, "member")
	must(err)
	session := testBrowserSession(t, db, account)
	const issuer, subject = "https://identity.example.com", "test-subject"
	must(db.LinkOIDCIdentity(ctx, account.ID, session, issuer, subject))
	key := []byte("test-passkey-id")
	must(db.AddPasskey(ctx, account.ID, session, "localhost", "Test key", key, []byte(`{}`)))
	passkey, err := db.PasskeyOwner(ctx, key, "localhost")
	must(err)

	const callback = "http://127.0.0.1:35671/oauth/callback"
	authorize := func(session string) (string, string) {
		t.Helper()
		challenge, browser := store.NewToken(), store.NewToken()
		id, err := db.BeginAuthorization(ctx, store.Authorization{
			RedirectURI: callback, Challenge: challenge, Label: "Member laptop", Platform: "Linux",
		}, browser)
		must(err)
		_, code, err := db.DecideAuthorization(ctx, id, browser, session, account.ID, true)
		must(err)
		return code, challenge
	}
	code, challenge := authorize(session)
	device, err := db.ExchangeAuthorization(ctx, code, callback, challenge)
	must(err)
	pendingCode, pendingChallenge := authorize(session)
	pairID, secret, err := db.BeginDevicePairing(ctx, account.ID, session)
	must(err)
	proof := store.NewToken()
	pairCode, err := db.ClaimDevicePairing(ctx, secret, proof, "Phone", "Android")
	must(err)
	must(db.DecideDevicePairing(ctx, account.ID, pairID, pairCode, true))
	reset, err := db.IssueGrant(ctx, "reset", "member", time.Minute)
	must(err)

	const vault = "/api/v1/vaults/70000000-0000-4000-8000-000000000001/bundle"
	bundle := func(method, token string, status int) string {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+vault, strings.NewReader("opaque encrypted vault data"))
		must(err)
		req.Header.Set("Authorization", "Bearer "+token)
		if method == http.MethodPut {
			req.Header.Set("If-None-Match", "*")
		}
		res, err := http.DefaultClient.Do(req)
		return checkResponse(t, res, err, status)
	}
	bundle(http.MethodPut, device.Access, http.StatusNoContent)

	const user = "/admin/users/member"
	const access = user + "/access"
	detail := get(admin, user, http.StatusOK)
	if !strings.Contains(detail, "Member laptop") || !strings.Contains(detail, "Revoke all sessions and devices") {
		t.Fatal("user detail omitted active device or access controls")
	}
	form := url.Values{"csrf": {csrf(detail)}, "action": {"suspend"}, "confirmed": {"yes"}}
	get(member, user, http.StatusForbidden)
	post(member, access, form, http.StatusForbidden)
	post(admin, access, url.Values{"action": {"suspend"}, "confirmed": {"yes"}}, http.StatusForbidden)
	post(admin, access, url.Values{"csrf": {csrf(detail)}, "action": {"suspend"}}, http.StatusBadRequest)
	post(admin, "/admin/users/owner/access", form, http.StatusForbidden)
	post(admin, access, form, http.StatusSeeOther)
	post(admin, access, form, http.StatusSeeOther) // Repeated suspension is a no-op.
	get(member, "/api/v1/me", http.StatusUnauthorized)
	bundle(http.MethodGet, device.Access, http.StatusUnauthorized)
	_, err = db.RefreshDevice(ctx, device.Refresh)
	expect(err, store.ErrDeviceToken)
	policy, err := db.DeviceVaultPolicy(ctx, device.Refresh)
	must(err)
	if policy.State != "suspended" || policy.DeviceID != device.DeviceID || len(policy.Removals) != 0 {
		t.Fatalf("suspension did not produce a read-only policy: %+v", policy)
	}
	_, err = db.ExchangeAuthorization(ctx, pendingCode, callback, pendingChallenge)
	expect(err, store.ErrGrant)
	_, err = db.RedeemDevicePairing(ctx, secret, proof)
	expect(err, store.ErrGrant)
	expect(db.ResetPassword(ctx, reset, hash), store.ErrGrant)
	_, _, err = db.BeginDevicePairing(ctx, account.ID, session)
	expect(err, store.ErrSession)
	_, err = db.StartOIDCSession(ctx, issuer, subject, "", time.Now().Add(time.Hour))
	expect(err, store.ErrAccount)
	_, err = db.PasskeyOwner(ctx, key, "localhost")
	expect(err, store.ErrAccount)
	_, err = db.StartPasskeySession(ctx, passkey, key, []byte(`{}`), "", time.Now().Add(time.Hour))
	expect(err, store.ErrAccount)
	signIn(member, "member", http.StatusUnauthorized)
	detail = get(admin, user, http.StatusOK)
	if !strings.Contains(detail, "Suspended") || strings.Count(detail, "Account suspended</strong>") != 1 ||
		!strings.Contains(detail, "by owner") {
		t.Fatal("user detail did not show the audited suspension")
	}

	form.Set("action", "reactivate")
	post(admin, access, form, http.StatusSeeOther)
	signIn(member, "member", http.StatusSeeOther)
	bundle(http.MethodGet, device.Access, http.StatusUnauthorized)
	_, err = db.RefreshDevice(ctx, device.Refresh)
	expect(err, store.ErrDeviceToken)
	policy, err = db.DeviceVaultPolicy(ctx, device.Refresh)
	must(err)
	if policy.State != "revoked" {
		t.Fatal("reactivation made a revoked installation active")
	}
	_, err = db.Session(ctx, session)
	expect(err, store.ErrAccount)
	code, challenge = authorize(testBrowserSession(t, db, account))
	fresh, err := db.ExchangeAuthorization(ctx, code, callback, challenge)
	must(err)
	if got := bundle(http.MethodGet, fresh.Access, http.StatusOK); got != "opaque encrypted vault data" {
		t.Fatal("reactivation did not preserve the member's vault")
	}

	form.Set("action", "revoke")
	post(admin, access, form, http.StatusSeeOther)
	get(member, "/api/v1/me", http.StatusUnauthorized)
	bundle(http.MethodGet, fresh.Access, http.StatusUnauthorized)
	signIn(member, "member", http.StatusSeeOther)
	detail = get(admin, user, http.StatusOK)
	if !strings.Contains(detail, "Account reactivated") || !strings.Contains(detail, "Sessions and devices revoked") {
		t.Fatal("reactivation and revocation were not audited")
	}
}
