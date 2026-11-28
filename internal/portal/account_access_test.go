package portal

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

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
	completeTestBrowserMFA(t, db, admin, server.URL)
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

func TestAdminAccountDeletion(t *testing.T) {
	db, databaseURL := testStore(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	must(err)
	hash := hashPassword(testPassword)
	must(db.CreateAccount(ctx, "owner", "", hash, "setup", setup))
	must(db.CreateAccount(ctx, "member", "member@example.com", hash, "open", ""))
	owner, _, err := db.Credentials(ctx, "owner")
	must(err)
	member, _, err := db.Credentials(ctx, "member")
	must(err)
	org, err := db.CreateOrganization(ctx, owner.ID, "Shared Team")
	must(err)
	invite, err := db.IssueOrganizationInvite(ctx, org.ID, owner.ID, "member")
	must(err)
	_, err = db.RedeemOrganizationInvite(ctx, invite, "member", "", "", member.ID)
	must(err)
	session := testBrowserSession(t, db, member)
	must(db.LinkOIDCIdentity(ctx, member.ID, session, "https://identity.example.com", "test-subject"))
	must(db.AddPasskey(ctx, member.ID, session, "localhost", "Test key", []byte("test-passkey-id"), []byte("{}")))

	conn, err := pgx.Connect(ctx, databaseURL)
	must(err)
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	_, err = conn.Exec(ctx, `WITH vault AS (
		INSERT INTO personal_vault_bundles(account_id,vault_id,etag,bundle)
		VALUES ($1,gen_random_uuid(),'current',decode('01','hex')) RETURNING account_id,vault_id
	)
	INSERT INTO personal_vault_snapshots(account_id,vault_id,etag,bundle,before_restore)
	SELECT account_id,vault_id,'older',decode('02','hex'),false FROM vault`, member.ID)
	must(err)
	_, err = conn.Exec(ctx, `INSERT INTO account_preferences(account_id) VALUES ($1)`, member.ID)
	must(err)

	origin, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, origin, "open", 1024))
	t.Cleanup(server.Close)
	admin, regular := deviceTestClient(t), deviceTestClient(t)
	get := func(client *http.Client, path string, status int) string {
		t.Helper()
		response, err := client.Get(server.URL + path)
		return checkResponse(t, response, err, status)
	}
	post := func(client *http.Client, formPath, path string, fields url.Values, status int) {
		t.Helper()
		match := csrfField.FindStringSubmatch(get(client, formPath, http.StatusOK))
		if len(match) != 2 {
			t.Fatal("form missing CSRF token")
		}
		fields.Set("csrf", match[1])
		response, err := client.PostForm(server.URL+path, fields)
		checkResponse(t, response, err, status)
	}
	post(admin, "/sign-in", "/sign-in", url.Values{"username": {"owner"}, "password": {testPassword}}, http.StatusSeeOther)
	completeTestBrowserMFA(t, db, admin, server.URL)
	post(regular, "/sign-in", "/sign-in", url.Values{"username": {"member"}, "password": {testPassword}}, http.StatusSeeOther)

	const detail = "/admin/users/member"
	const deletion = detail + "/delete"
	confirm := url.Values{"confirm_username": {"member"}, "current_password": {testPassword}}
	post(regular, "/account", deletion, confirm, http.StatusForbidden)
	response, err := admin.PostForm(server.URL+deletion, url.Values{"confirm_username": {"member"}, "current_password": {testPassword}})
	checkResponse(t, response, err, http.StatusForbidden)
	confirm.Set("confirm_username", "owner")
	post(admin, "/admin/users/owner", "/admin/users/owner/delete", confirm, http.StatusForbidden)
	confirm.Set("confirm_username", "member")
	post(admin, detail, deletion, confirm, http.StatusConflict)

	access := url.Values{"action": {"suspend"}, "confirmed": {"yes"}}
	setSuspensionAge := func(age time.Duration) {
		t.Helper()
		_, err := conn.Exec(ctx, `UPDATE accounts SET suspended_at=clock_timestamp()-make_interval(secs=>$2) WHERE id=$1`, member.ID, age.Seconds())
		must(err)
	}
	post(admin, detail, detail+"/access", access, http.StatusSeeOther)
	setSuspensionAge(30*time.Hour*24 - time.Hour)
	if body := get(admin, detail, http.StatusOK); !strings.Contains(body, "Deletion becomes available") || strings.Contains(body, "Delete account permanently") {
		t.Fatal("the page did not show the cooldown")
	}
	post(admin, detail, deletion, confirm, http.StatusConflict)
	setSuspensionAge(30*time.Hour*24 + time.Hour)
	if body := get(admin, detail, http.StatusOK); !strings.Contains(body, "Remove this user from") || strings.Contains(body, "Delete account permanently") {
		t.Fatal("the page did not show the membership restriction")
	}
	post(admin, detail, deletion, confirm, http.StatusConflict)
	must(db.ChangeOrganizationMember(ctx, org.ID, owner.ID, "member", ""))
	access.Set("action", "reactivate")
	post(admin, detail, detail+"/access", access, http.StatusSeeOther)
	access.Set("action", "suspend")
	post(admin, detail, detail+"/access", access, http.StatusSeeOther)
	post(admin, detail, deletion, confirm, http.StatusConflict)

	setSuspensionAge(30*time.Hour*24 + time.Hour)
	if body := get(admin, detail, http.StatusOK); !strings.Contains(body, "Delete account permanently") {
		t.Fatal("eligible account is missing the delete form")
	}
	confirm.Set("current_password", "incorrect")
	post(admin, detail, deletion, confirm, http.StatusForbidden)
	confirm.Set("current_password", testPassword)
	confirm.Set("confirm_username", "MEMBER")
	post(admin, detail, deletion, confirm, http.StatusBadRequest)
	confirm.Set("confirm_username", "member")
	post(admin, detail, deletion, confirm, http.StatusSeeOther)
	get(admin, detail, http.StatusNotFound)
	if body := get(admin, "/admin/users?access=deleted", http.StatusOK); !strings.Contains(body, "Account deleted.") {
		t.Fatal("deletion confirmation is missing")
	}

	var deleted bool
	err = conn.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM account_deletions WHERE username='member' AND actor='owner'
		AND deleted_at-suspended_at >= interval '720 hours'
	) AND NOT EXISTS (
		SELECT account_id FROM account_preferences WHERE account_id=$1
		UNION ALL SELECT account_id FROM personal_vault_bundles WHERE account_id=$1
		UNION ALL SELECT account_id FROM personal_vault_snapshots WHERE account_id=$1
		UNION ALL SELECT account_id FROM oidc_identities WHERE account_id=$1
		UNION ALL SELECT account_id FROM passkeys WHERE account_id=$1
	)`, member.ID).Scan(&deleted)
	must(err)
	if !deleted {
		t.Fatal("deletion did not keep its audit record and purge the member's data")
	}
	if _, err := db.AdminOrganization(ctx, org.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "member", "", hash, "open", ""); !errors.Is(err, store.ErrUsername) {
		t.Fatalf("registering a reserved username returned %v", err)
	}
	invite, err = db.IssueOrganizationInvite(ctx, org.ID, owner.ID, "member")
	must(err)
	if _, err := db.RedeemOrganizationInvite(ctx, invite, "member", "", hash, 0); !errors.Is(err, store.ErrUsername) {
		t.Fatalf("registration with an organization invite and reserved username returned %v", err)
	}

	must(db.CreateAccount(ctx, "immediate", "", hash, "open", ""))
	immediate, _, err := db.Credentials(ctx, "immediate")
	must(err)
	invite, err = db.IssueOrganizationInvite(ctx, org.ID, owner.ID, "immediate")
	must(err)
	_, err = db.RedeemOrganizationInvite(ctx, invite, "immediate", "", "", immediate.ID)
	must(err)
	handler, err := NewWithSettings(ctx, db, origin, 1024, SettingsDefaults{
		Registration: "open", AllowImmediateAccountDeletion: true,
	}, nil)
	must(err)
	server = httptest.NewServer(handler)
	t.Cleanup(server.Close)
	admin = deviceTestClient(t)
	post(admin, "/sign-in", "/sign-in", url.Values{"username": {"owner"}, "password": {testPassword}}, http.StatusSeeOther)
	completeTestBrowserMFA(t, db, admin, server.URL)
	const immediateDetail = "/admin/users/immediate"
	confirm.Set("confirm_username", "immediate")
	post(admin, immediateDetail, immediateDetail+"/delete", confirm, http.StatusConflict)
	post(admin, immediateDetail, immediateDetail+"/access", access, http.StatusSeeOther)
	post(admin, immediateDetail, immediateDetail+"/delete", confirm, http.StatusConflict)
	must(db.ChangeOrganizationMember(ctx, org.ID, owner.ID, "immediate", ""))
	if body := get(admin, immediateDetail, http.StatusOK); !strings.Contains(body, "Delete account permanently") {
		t.Fatal("the immediate deletion setting did not make the form available after suspension")
	}
	post(admin, immediateDetail, immediateDetail+"/delete", confirm, http.StatusSeeOther)
	get(admin, immediateDetail, http.StatusNotFound)
}
