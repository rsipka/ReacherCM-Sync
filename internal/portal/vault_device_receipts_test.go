package portal

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestVaultDeviceReceipts(t *testing.T) {
	db, _ := testStore(t)
	ctx := t.Context()
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hash := hashPassword(testPassword)
	if err := db.CreateAccount(ctx, "owner", "", hash, "setup", setup); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "other", "", hash, "open", ""); err != nil {
		t.Fatal(err)
	}
	owner, _, err := db.Credentials(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := db.Credentials(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	origin, _ := url.Parse("http://127.0.0.1:8080")
	server := httptest.NewServer(New(db, origin, "invite", 1024))
	t.Cleanup(server.Close)
	native := deviceTestClient(t)
	enroll := func(account store.Account, label string) store.DeviceTokens {
		t.Helper()
		const callback = "http://127.0.0.1:35671/oauth/callback"
		challenge, browser := store.NewToken(), store.NewToken()
		id, err := db.BeginAuthorization(ctx, store.Authorization{
			RedirectURI: callback, Challenge: challenge, Label: label, Platform: "Linux",
		}, browser)
		if err != nil {
			t.Fatal(err)
		}
		_, code, err := db.DecideAuthorization(ctx, id, browser, testBrowserSession(t, db, account), account.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := db.ExchangeAuthorization(ctx, code, callback, challenge)
		if err != nil {
			t.Fatal(err)
		}
		return tokens
	}
	a, b, outsider := enroll(owner, "First laptop"), enroll(owner, "Second laptop"), enroll(other, "Other laptop")
	const id = "70000000-0000-4000-8000-000000000049"
	api := "/api/v1/vaults/" + id
	request := func(method, path, bearer, header, revision, body string, status int) string {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		if header != "" {
			req.Header.Set(header, revision)
		}
		response, err := native.Do(req)
		checkResponse(t, response, err, status)
		return response.Header.Get("ETag")
	}
	receipt := func(tokens store.DeviceTokens, revision string, status int) {
		t.Helper()
		request("POST", api+"/applied", tokens.Access, "If-Match", revision, "", status)
	}
	one := request("PUT", api+"/bundle", a.Access, "If-None-Match", "*", "opaque revision one", http.StatusNoContent)
	request("GET", api+"/bundle", b.Access, "", "", "", http.StatusOK)
	receipt(a, "*", http.StatusBadRequest)
	request("POST", api+"/applied", a.Access, "", "", "", http.StatusPreconditionRequired)
	receipt(outsider, one, http.StatusNotFound)

	session, err := db.StartSession(ctx, owner, hash, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	view := func() string {
		t.Helper()
		req, err := http.NewRequest("GET", server.URL+"/vaults/"+id+"/devices", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: "reachersync_session", Value: session})
		response, err := native.Do(req)
		return checkResponse(t, response, err, http.StatusOK)
	}
	if page := view(); strings.Count(page, "No report yet") != 2 {
		t.Fatal("a download or upload was counted as a completed sync")
	}
	receipt(a, one, http.StatusNoContent)
	if page := view(); strings.Count(page, "Up to date") != 1 || strings.Count(page, "No report yet") != 1 {
		t.Fatal("receipt did not change exactly one device status")
	}
	two := request("PUT", api+"/bundle", b.Access, "If-Match", one, "opaque revision two", http.StatusNoContent)
	receipt(b, two, http.StatusNoContent)
	receipt(b, one, http.StatusPreconditionFailed)
	if page := view(); strings.Count(page, "Behind") != 1 || strings.Count(page, "Up to date") != 1 ||
		strings.Contains(page, "Other laptop") || strings.Contains(page, "opaque revision") {
		t.Fatal("portal showed incorrect or private device status")
	}
	if err := db.RevokeDevice(ctx, owner.ID, a.DeviceID); err != nil {
		t.Fatal(err)
	}
	receipt(a, two, http.StatusUnauthorized)
	if page := view(); strings.Contains(page, "First laptop") || !strings.Contains(page, "Second laptop") {
		t.Fatal("portal did not hide the revoked device")
	}
}
