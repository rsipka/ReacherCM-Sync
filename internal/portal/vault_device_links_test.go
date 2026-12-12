package portal

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestAppInitiatedMobileSignInAndVaultApproval(t *testing.T) {
	db, _ := testStore(t)
	setup, err := db.IssueGrant(t.Context(), "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hash := hashPassword(testPassword)
	if err := db.CreateAccount(t.Context(), "owner", "", hash, "setup", setup); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(t.Context(), "other", "", hash, "open", ""); err != nil {
		t.Fatal(err)
	}
	origin, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, origin, "invite", 1024))
	defer server.Close()

	get := func(client *http.Client, path string, status int) string {
		t.Helper()
		response, err := client.Get(server.URL + path)
		return checkResponse(t, response, err, status)
	}
	form := func(client *http.Client, path string, fields url.Values, status int) string {
		t.Helper()
		response, err := client.PostForm(server.URL+path, fields)
		return checkResponse(t, response, err, status)
	}
	csrf := func(body string) string {
		t.Helper()
		match := csrfField.FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatal("missing CSRF field")
		}
		return match[1]
	}
	enroll := func(username, platform, decision string) store.DeviceTokens {
		t.Helper()
		browser, phone := deviceTestClient(t), deviceTestClient(t)
		state, proof := store.NewToken(), store.NewToken()
		sum := sha256.Sum256([]byte(proof))
		params := url.Values{"client_id": {mobileClient}, "response_type": {"code"},
			"redirect_uri": {store.MobileAuthorizationTarget}, "state": {state},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
			"device_name": {"Test " + platform}, "platform": {platform}}
		fields := url.Values{"state": {state}, "code_verifier": {proof}}
		form(phone, "/oauth/mobile/redeem", fields, http.StatusAccepted)
		response, err := browser.Get(server.URL + "/oauth/authorize?" + params.Encode())
		if err != nil {
			t.Fatal(err)
		}
		redirect := response.Header.Get("Location")
		checkResponse(t, response, nil, http.StatusSeeOther)
		requestURL, err := url.Parse(redirect)
		if err != nil {
			t.Fatal(err)
		}
		request := requestURL.Query().Get("request")
		get(browser, redirect, http.StatusSeeOther)
		login := get(browser, "/sign-in?request="+request, http.StatusOK)
		form(browser, "/sign-in", url.Values{"csrf": {csrf(login)}, "request": {request},
			"username": {username}, "password": {testPassword}}, http.StatusSeeOther)
		if username == "owner" {
			get(browser, redirect, http.StatusSeeOther)
			if !completeTestBrowserMFA(t, db, browser, server.URL) {
				t.Fatal("mobile sign-in bypassed the admin MFA gate")
			}
		}
		approve := get(browser, redirect, http.StatusOK)
		body := form(browser, "/oauth/authorize", url.Values{"csrf": {csrf(approve)}, "request": {request},
			"decision": {decision}}, http.StatusOK)
		if !strings.Contains(body, "Return to Reacher CM") {
			t.Fatal("portal did not provide a way to continue")
		}
		form(phone, "/oauth/mobile/redeem", url.Values{"state": {state}, "code_verifier": {store.NewToken()}}, http.StatusAccepted)
		if decision == "deny" {
			form(phone, "/oauth/mobile/redeem", fields, http.StatusForbidden)
			return store.DeviceTokens{}
		}
		var device store.DeviceTokens
		if err := json.Unmarshal([]byte(form(phone, "/oauth/mobile/redeem", fields, http.StatusOK)), &device); err != nil {
			t.Fatal(err)
		}
		form(phone, "/oauth/mobile/redeem", fields, http.StatusAccepted)
		return device
	}
	enroll("owner", "Android", "deny")
	phone := enroll("owner", "iOS", "approve")
	trusted := enroll("owner", "Android", "approve")
	stranger := enroll("other", "Android", "approve")

	const base = "/api/v1/vault-device-links"
	api := func(device store.DeviceTokens, action, id, value string, status int) string {
		t.Helper()
		method, path, body := http.MethodGet, base, ""
		if action != "" {
			method, path = http.MethodPost, base+"/"+action
			body = url.Values{"id": {id}, "value": {value}}.Encode()
		}
		request, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Authorization", "Bearer "+device.Access)
		response, err := http.DefaultClient.Do(request)
		return checkResponse(t, response, err, status)
	}
	var link store.VaultDeviceLink
	if err := json.Unmarshal([]byte(api(phone, "start", "", store.NewToken(), 200)), &link); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(api(trusted, "", "", "", 200), link.ID) {
		t.Fatal("trusted device did not discover request")
	}
	for device, reason := range map[*store.DeviceTokens]string{&stranger: "other_account", &phone: "own_request"} {
		if strings.Contains(api(*device, "", "", "", 200), link.ID) {
			t.Fatal("request visible on the wrong device")
		}
		if !strings.Contains(api(*device, "claim", link.ID, store.NewToken(), http.StatusConflict), reason) {
			t.Fatalf("claim did not say %s", reason)
		}
	}
	api(trusted, "claim", link.ID, store.NewToken(), 200)
	if !strings.Contains(api(trusted, "claim", link.ID, store.NewToken(), http.StatusConflict), "already_claimed") {
		t.Fatal("second claim did not say already_claimed")
	}
	api(trusted, "reveal", link.ID, store.NewToken(), http.StatusGone)
	ciphertext := base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	api(trusted, "deliver", link.ID, ciphertext, http.StatusGone)
	api(phone, "reveal", link.ID, store.NewToken(), 200)
	api(phone, "deliver", link.ID, ciphertext, http.StatusGone)
	api(trusted, "deliver", link.ID, ciphertext, 200)
	api(trusted, "deliver", link.ID, ciphertext, http.StatusGone)
	if !strings.Contains(api(phone, "status", link.ID, "", 200), ciphertext) {
		t.Fatal("receiving device did not get the sealed payload")
	}
	api(stranger, "status", link.ID, "", http.StatusGone)
	api(phone, "cancel", link.ID, "", 200)
	api(phone, "status", link.ID, "", http.StatusGone)
	api(trusted, "claim", link.ID, store.NewToken(), http.StatusGone)
}
