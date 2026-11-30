package portal

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestMobilePairingApprovalAndSingleUse(t *testing.T) {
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
	t.Cleanup(server.Close)
	owner, other, phone := deviceTestClient(t), deviceTestClient(t), deviceTestClient(t)

	get := func(client *http.Client, path string, status int) string {
		t.Helper()
		response, err := client.Get(server.URL + path)
		return checkResponse(t, response, err, status)
	}
	post := func(client *http.Client, path string, fields url.Values, status int) string {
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
	signIn := func(client *http.Client, username string) {
		t.Helper()
		post(client, "/sign-in", url.Values{"csrf": {csrf(get(client, "/sign-in", 200))},
			"username": {username}, "password": {testPassword}}, http.StatusSeeOther)
	}
	signIn(owner, "owner")
	completeTestBrowserMFA(t, db, owner, server.URL)
	signIn(other, "other")
	begin := func() (string, string) {
		t.Helper()
		body := post(owner, "/devices/add/pair", url.Values{"csrf": {csrf(get(owner, "/devices/add", 200))}}, 200)
		if !strings.Contains(body, "data:image/png;base64,") {
			t.Fatal("portal did not render a local pairing QR")
		}
		secret := regexp.MustCompile(`reachercm-pair1:http://localhost:8080#([\w-]{43})`).FindStringSubmatch(body)
		path := regexp.MustCompile(`href="(/devices/add/pair/[\w-]{43})"`).FindStringSubmatch(body)
		if len(secret) != 2 || len(path) != 2 {
			t.Fatal("missing pairing browser path or phone code")
		}
		return path[1], secret[1]
	}
	path, secret := begin()
	get(other, path, http.StatusGone)
	proof := store.NewToken()
	claim := url.Values{"secret": {secret}, "proof": {proof}, "device_name": {"My phone"}, "platform": {"Android"}}
	redeem := url.Values{"secret": {secret}, "proof": {proof}}
	const api = "/api/v1/device-pairing/"
	post(phone, api+"redeem", redeem, http.StatusGone)
	var verification map[string]string
	if err := json.Unmarshal([]byte(post(phone, api+"claim", claim, 200)), &verification); err != nil {
		t.Fatal(err)
	}
	code := verification["code"]
	if len(code) != 6 {
		t.Fatal("missing six-digit verification")
	}
	post(phone, api+"claim", claim, http.StatusGone)
	post(phone, api+"redeem", redeem, http.StatusAccepted)
	pair := get(owner, path, 200)
	if !strings.Contains(pair, code) || !strings.Contains(pair, "My phone") || strings.Contains(pair, secret) {
		t.Fatal("browser approval did not identify the phone cleanly")
	}
	decision := url.Values{"csrf": {csrf(pair)}, "decision": {"approve"}, "code": {"wrong"}}
	post(owner, path, decision, http.StatusGone)
	decision.Set("code", code)
	decision.Set("csrf", csrf(get(other, "/devices", 200)))
	post(other, path, decision, http.StatusGone)
	post(phone, api+"redeem", redeem, http.StatusAccepted)
	decision.Set("csrf", csrf(pair))
	post(owner, path, decision, http.StatusSeeOther)
	post(phone, api+"redeem", url.Values{"secret": {secret}, "proof": {store.NewToken()}}, http.StatusGone)
	var tokens store.DeviceTokens
	if err := json.Unmarshal([]byte(post(phone, api+"redeem", redeem, 200)), &tokens); err != nil {
		t.Fatal(err)
	}
	account, deviceID, err := db.DeviceAccount(t.Context(), tokens.Access)
	if err != nil || account.Username != "owner" || deviceID != tokens.DeviceID {
		t.Fatalf("paired device did not belong to intended account: %v", err)
	}
	device, err := db.FindDevice(t.Context(), account.ID, deviceID)
	if err != nil || device.Label != "My phone" || device.Platform != "Android" {
		t.Fatalf("paired device metadata did not match: %v", err)
	}
	post(phone, api+"redeem", redeem, http.StatusGone)

	t.Run("ClaimIndependentOfBrowserLoginTraffic", func(t *testing.T) {
		_, pairingSecret := begin()
		fields := url.Values{"secret": {pairingSecret}, "proof": {store.NewToken()}, "device_name": {"Tablet"}, "platform": {"iOS"}}
		r := httptest.NewRequest(http.MethodPost, api+"claim", strings.NewReader(fields.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("step", "claim")
		portal := &Portal{store: db, settings: &serverSettings{}}
		source := portal.clientAddress(r)
		for range 60 {
			portal.signInAttempts.allow(source, "")
		}
		w := httptest.NewRecorder()
		portal.mobilePairing(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("QR claim after unrelated login traffic: HTTP %d", w.Code)
		}
	})
	t.Run("RecoverLostRefreshResponse", func(t *testing.T) {
		fields := url.Values{"client_id": {desktopClient}, "grant_type": {"refresh_token"}, "refresh_token": {tokens.Refresh}, "retry_secret": {store.NewToken()}}
		rotate := func() store.DeviceTokens {
			var value store.DeviceTokens
			if err := json.Unmarshal([]byte(post(phone, "/oauth/token", fields, 200)), &value); err != nil {
				t.Fatal(err)
			}
			return value
		}
		first := rotate()
		recovered := rotate()
		if recovered.Refresh != first.Refresh || recovered.DeviceID != first.DeviceID || first.Refresh == tokens.Refresh {
			t.Fatal("identical refresh retry failed to recover the rotated credentials")
		}
		fields.Set("retry_secret", store.NewToken())
		post(phone, "/oauth/token", fields, http.StatusBadRequest)
		if _, _, err := db.DeviceAccount(t.Context(), first.Access); err != store.ErrDeviceToken {
			t.Fatal("mismatched retry did not revoke the device")
		}
	})
	path, secret = begin()
	claim.Set("secret", secret)
	post(phone, api+"claim", claim, 200)
	pair = get(owner, path, 200)
	post(owner, path, url.Values{"csrf": {csrf(pair)}, "decision": {"cancel"}}, http.StatusSeeOther)
	redeem.Set("secret", secret)
	post(phone, api+"redeem", redeem, http.StatusGone)
}
