package portal

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestLoopbackRedirect(t *testing.T) {
	for _, allowed := range []string{
		"http://127.0.0.1:35671/oauth/callback",
		"http://[::1]:35671/oauth/callback",
	} {
		if !loopbackRedirect(allowed) {
			t.Errorf("rejected callback %s", allowed)
		}
	}
	for _, rejected := range []string{
		"https://127.0.0.1:35671/oauth/callback",
		"http://localhost:35671/oauth/callback",
		"http://127.0.0.1/oauth/callback",
		"http://127.0.0.1:0/oauth/callback",
		"http://127.0.0.1:65536/oauth/callback",
		"http://127.0.0.1:35671/oauth/callback?next=other",
		"http://127.0.0.1:35671/oauth/callback#fragment",
		"http://127.0.0.1:35671/oauth/call%62ack",
		"http://example.com@127.0.0.1:35671/oauth/callback",
		"http://127.0.0.1.example.com:35671/oauth/callback",
	} {
		if loopbackRedirect(rejected) {
			t.Errorf("accepted callback %s", rejected)
		}
	}
}

func TestDeviceEnrollment(t *testing.T) {
	db, _ := testStore(t)
	ctx := t.Context()
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hash := hashPassword(testPassword)
	if err := db.CreateAccount(ctx, "operator", "", hash, "setup", setup); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "other", "", hash, "open", ""); err != nil {
		t.Fatal(err)
	}

	origin, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, origin, "invite", 1024))
	t.Cleanup(server.Close)
	browser := deviceTestClient(t)
	other := deviceTestClient(t)
	native := &http.Client{Timeout: 5 * time.Second}
	request := func(client *http.Client, method, path string, form url.Values, bearer string, status int) (string, string) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return checkResponse(t, res, nil, status), res.Header.Get("Location")
	}
	csrf := func(body string) string {
		t.Helper()
		match := csrfField.FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatalf("missing form token in %s", body)
		}
		return match[1]
	}
	signIn := func(client *http.Client, path, username, requestID string) string {
		t.Helper()
		page, _ := request(client, http.MethodGet, path, nil, "", http.StatusOK)
		_, next := request(client, http.MethodPost, "/sign-in",
			url.Values{"csrf": {csrf(page)}, "request": {requestID}, "username": {username}, "password": {testPassword}}, "", http.StatusSeeOther)
		if completeTestBrowserMFA(t, db, client, server.URL) {
			return signedInPath(requestID)
		}
		return next
	}
	const callback = "http://127.0.0.1:35671/oauth/callback"
	start := func(label, target, verifier, state string) url.Values {
		t.Helper()
		sum := sha256.Sum256([]byte(verifier))
		return url.Values{
			"client_id": {desktopClient}, "response_type": {"code"}, "redirect_uri": {target},
			"state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
			"code_challenge_method": {"S256"}, "device_name": {label}, "platform": {"Linux"},
		}
	}
	callbackURL := func(location, state string) *url.URL {
		t.Helper()
		u, err := url.Parse(location)
		if err != nil || u.Scheme+"://"+u.Host+u.Path != callback || u.Query().Get("state") != state {
			t.Fatalf("unexpected callback URL")
		}
		return u
	}
	refresh := func(token string, status int) store.DeviceTokens {
		t.Helper()
		body, _ := request(native, http.MethodPost, "/oauth/token",
			url.Values{"grant_type": {"refresh_token"}, "client_id": {desktopClient}, "refresh_token": {token}}, "", status)
		var issued store.DeviceTokens
		if err := json.Unmarshal([]byte(body), &issued); err != nil {
			t.Fatal(err)
		}
		return issued
	}
	verifier, state := store.NewToken(), store.NewToken()
	request(browser, http.MethodGet, "/oauth/authorize?"+start("Desktop", "http://example.com/oauth/callback", verifier, state).Encode(), nil, "", http.StatusBadRequest)

	enroll := func(label, decision string, initiallySignedIn bool) store.DeviceTokens {
		t.Helper()
		v, state := store.NewToken(), store.NewToken()
		_, approval := request(browser, http.MethodGet, "/oauth/authorize?"+start(label, callback, v, state).Encode(), nil, "", http.StatusSeeOther)
		request(other, http.MethodGet, approval, nil, "", http.StatusBadRequest)
		parsed, _ := url.Parse(approval)
		id := parsed.Query().Get("request")
		if !initiallySignedIn {
			_, login := request(browser, http.MethodGet, approval, nil, "", http.StatusSeeOther)
			if login != "/sign-in?request="+id || signIn(browser, login, "operator", id) != approval {
				t.Fatal("sign-in did not return to the pending approval")
			}
		}
		page, _ := request(browser, http.MethodGet, approval, nil, "", http.StatusOK)
		if !strings.Contains(page, label) || !strings.Contains(page, "operator") {
			t.Fatal("installation or account missing from approval")
		}
		form := url.Values{"csrf": {csrf(page)}, "request": {id}, "decision": {decision}}
		_, location := request(browser, http.MethodPost, "/oauth/authorize", form, "", http.StatusSeeOther)
		u := callbackURL(location, state)
		request(browser, http.MethodPost, "/oauth/authorize", form, "", http.StatusBadRequest)
		if decision == "deny" {
			if u.Query().Get("error") != "access_denied" || u.Query().Has("code") {
				t.Fatal("denial returned an unexpected response")
			}
			return store.DeviceTokens{}
		}
		exchange := url.Values{
			"grant_type": {"authorization_code"}, "client_id": {desktopClient}, "code": {u.Query().Get("code")},
			"redirect_uri": {callback}, "code_verifier": {store.NewToken()},
		}
		request(native, http.MethodPost, "/oauth/token", exchange, "", http.StatusBadRequest)
		exchange.Set("code_verifier", v)
		exchange.Set("redirect_uri", "http://127.0.0.1:35672/oauth/callback")
		request(native, http.MethodPost, "/oauth/token", exchange, "", http.StatusBadRequest)
		exchange.Set("redirect_uri", callback)
		body, _ := request(native, http.MethodPost, "/oauth/token", exchange, "", http.StatusOK)
		var tokens store.DeviceTokens
		if err := json.Unmarshal([]byte(body), &tokens); err != nil || !store.ValidToken(tokens.Access) ||
			!store.ValidToken(tokens.Refresh) || !store.ValidToken(tokens.DeviceID) {
			t.Fatal("token endpoint did not return installation credentials")
		}
		request(native, http.MethodPost, "/oauth/token", exchange, "", http.StatusBadRequest)
		return tokens
	}

	first := enroll("Primary desktop", "approve", false)
	second := enroll("Secondary desktop", "approve", true)

	const vault = "/api/v1/vaults/70000000-0000-4000-8000-000000000001/bundle"
	const otherVault = "/api/v1/vaults/70000000-0000-4000-8000-000000000002/bundle"
	bundle := func(method, path, token, header, condition, data string, status int) (string, string) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if header != "" {
			req.Header.Set(header, condition)
		}
		res, err := native.Do(req)
		body := checkResponse(t, res, err, status)
		return body, res.Header.Get("ETag")
	}
	getBundle := func(token, tag string, status int) (string, string) {
		t.Helper()
		return bundle(http.MethodGet, vault, token, "If-None-Match", tag, "", status)
	}
	putBundle := func(path, token, header, tag, data string, status int) string {
		t.Helper()
		_, etag := bundle(http.MethodPut, path, token, header, tag, data, status)
		return etag
	}

	if body, _ := getBundle(first.Access, "", http.StatusNotFound); !strings.Contains(body, "vault_bundle_missing") {
		t.Fatalf("a missing vault is not marked as such: %q", body)
	}
	missing, err := http.NewRequest(http.MethodGet, server.URL+vault, nil)
	if err != nil {
		t.Fatal(err)
	}
	missing.Header.Set("Authorization", "Bearer "+first.Access)
	if res, err := native.Do(missing); err != nil || res.Header.Get("X-Reacher-Vault-Missing") != "1" {
		t.Fatal("a missing vault's 404 lacks X-Reacher-Vault-Missing")
	} else {
		res.Body.Close()
	}
	getBundle("", "", http.StatusUnauthorized)
	putBundle(vault, first.Access, "", "", "opaque", http.StatusPreconditionRequired)
	putBundle(vault, first.Access, "If-None-Match", "*", strings.Repeat("a", 1025), http.StatusRequestEntityTooLarge)
	const encrypted = "\x00\xffopaque data"
	oldETag := putBundle(vault, first.Access, "If-None-Match", "*", encrypted, http.StatusNoContent)
	if body, tag := getBundle(second.Access, "", http.StatusOK); body != encrypted || tag != oldETag || !vaultETag.MatchString(tag) {
		t.Fatal("bundle did not round trip byte for byte")
	}
	for _, match := range []string{"W/" + oldETag, "*", `"old", ` + oldETag} {
		if body, tag := getBundle(second.Access, match, http.StatusNotModified); body != "" || tag != oldETag {
			t.Fatal("conditional download lost the revision or returned data")
		}
	}
	putBundle(vault, second.Access, "If-None-Match", "*", "duplicate", http.StatusPreconditionFailed)
	putBundle(otherVault, second.Access, "If-None-Match", "*", "different id", http.StatusConflict)
	newETag := putBundle(vault, first.Access, "If-Match", oldETag, "updated opaque data", http.StatusNoContent)
	putBundle(vault, second.Access, "If-Match", oldETag, "stale opaque data", http.StatusPreconditionFailed)
	if body, tag := getBundle(second.Access, oldETag, http.StatusOK); body != "updated opaque data" || tag != newETag || tag == oldETag {
		t.Fatal("stale write replaced the newer bundle")
	}
	listed, _ := bundle(http.MethodGet, "/api/v1/vaults", second.Access, "", "", "", http.StatusOK)
	if !strings.Contains(listed, "70000000-0000-4000-8000-000000000001") {
		t.Fatal("account vault list did not contain its personal vault")
	}
	enroll("Denied desktop", "deny", true)

	type preferenceResponse struct {
		store.Preferences
		Supported []string `json:"supported"`
	}
	preferences := func(client *http.Client, method, bearer, body string, status int) preferenceResponse {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+"/api/v1/preferences", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(req)
		response := checkResponse(t, res, err, status)
		var prefs preferenceResponse
		if status == http.StatusOK || status == http.StatusConflict {
			if err := json.Unmarshal([]byte(response), &prefs); err != nil {
				t.Fatal(err)
			}
		}
		return prefs
	}
	const get = http.MethodGet
	const patch = http.MethodPatch
	a := preferences(native, get, first.Access, "", http.StatusOK)
	b := preferences(native, get, second.Access, "", http.StatusOK)
	if a.Revision != 0 || b.Revision != 0 || a.Values == nil {
		t.Fatal("new account should have an empty preference snapshot")
	}
	if !strings.Contains(strings.Join(a.Supported, ","), "fontSize") {
		t.Fatal("snapshot did not advertise the expanded preferences")
	}
	preferences(native, patch, first.Access, `{"revision":0,"changes":{"fileEditorCommand":"/example"}}`, http.StatusBadRequest)
	preferences(native, patch, first.Access, `{"revision":0,"changes":{"theme":"custom"}}`, http.StatusBadRequest)
	preferences(browser, patch, "", `{"revision":0,"changes":{"theme":"dark"}}`, http.StatusForbidden)
	a = preferences(native, patch, first.Access, `{"revision":0,"changes":{"theme":"light","fontSize":"18","compactLayout":"false","sessionLogFolder":"/example/logs"}}`, http.StatusOK)
	res, err := browser.Get(server.URL + "/account/preferences")
	accountPage := checkResponse(t, res, err, http.StatusOK)
	if !strings.Contains(accountPage, `<option value="light" selected>`) ||
		!strings.Contains(accountPage, `href="/static/portal-dark.css" media="(prefers-color-scheme: dark)"`) {
		t.Fatal("the app preference editor should show the synced light value and keep the portal on System")
	}
	b = preferences(native, patch, second.Access, `{"revision":0,"changes":{"terminalCursorStyle":"block"}}`, http.StatusConflict)
	if a.Revision != 1 || b.Revision != a.Revision || b.Values["theme"] != "light" {
		t.Fatal("stale write should return the current snapshot")
	}
	b = preferences(native, patch, second.Access, `{"revision":1,"changes":{"terminalCursorStyle":"block"}}`, http.StatusOK)
	if b.Revision != 2 || b.Values["theme"] != "light" || b.Values["terminalCursorStyle"] != "block" {
		t.Fatal("retry lost an independent edit")
	}
	b = preferences(native, patch, second.Access, `{"revision":2,"changes":{"theme":null}}`, http.StatusOK)
	if b.Revision != 3 || len(b.Values) != 4 || b.Values["terminalCursorStyle"] != "block" ||
		b.Values["fontSize"] != "18" || b.Values["compactLayout"] != "false" || b.Values["sessionLogFolder"] != "/example/logs" {
		t.Fatal("reset changed fields other than the requested preference")
	}
	a = preferences(browser, get, "", "", http.StatusOK)
	if a.Revision != b.Revision {
		t.Fatal("portal and devices should read the same account settings")
	}

	type updateResult struct {
		conflict bool
		err      error
	}
	updates := make(chan updateResult, 2)
	for _, item := range []struct{ token, key, value string }{
		{first.Access, "theme", "dark"}, {second.Access, "locale", "cs"},
	} {
		go func() {
			_, conflict, err := db.PatchPreferences(ctx, store.PreferenceOwner{DeviceToken: item.token}, 3,
				map[string]*string{item.key: &item.value})
			updates <- updateResult{conflict, err}
		}()
	}
	firstUpdate, secondUpdate := <-updates, <-updates
	if firstUpdate.err != nil || secondUpdate.err != nil || firstUpdate.conflict == secondUpdate.conflict {
		t.Fatalf("simultaneous writes must accept only one: %+v %+v", firstUpdate, secondUpdate)
	}
	beforeRemoval := preferences(native, get, second.Access, "", http.StatusOK)
	if beforeRemoval.Revision != 4 || len(beforeRemoval.Values) != len(b.Values)+1 {
		t.Fatal("simultaneous writes committed more than once")
	}
	body, _ := request(native, http.MethodGet, "/api/v1/me", nil, first.Access, http.StatusOK)
	var identity struct {
		Username string     `json:"username"`
		DeviceID string     `json:"device_id"`
		Server   serverInfo `json:"server"`
	}
	if err := json.Unmarshal([]byte(body), &identity); err != nil || identity.DeviceID != first.DeviceID ||
		identity.Username != "operator" || !slices.Contains(identity.Server.Features, "terminal_history") {
		t.Fatal("native identity endpoint returned the wrong account or device")
	}
	list, _ := request(browser, http.MethodGet, "/api/v1/devices", nil, "", http.StatusOK)
	var devices []store.Device
	if err := json.Unmarshal([]byte(list), &devices); err != nil || len(devices) != 2 || devices[1].LastContact == nil {
		t.Fatal("portal device list did not show both installations and last contact")
	}

	signIn(other, "/sign-in", "other", "")
	foreignAccount, _, err := db.Credentials(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	challenge := store.NewToken()
	foreignBrowser := store.NewToken()
	foreignAuth, err := db.BeginAuthorization(ctx, store.Authorization{RedirectURI: callback, Challenge: challenge, Label: "Other account", Platform: "Linux"}, foreignBrowser)
	if err != nil {
		t.Fatal(err)
	}
	_, foreignCode, err := db.DecideAuthorization(ctx, foreignAuth, foreignBrowser, testBrowserSession(t, db, foreignAccount), foreignAccount.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	foreignTokens, err := db.ExchangeAuthorization(ctx, foreignCode, callback, challenge)
	if err != nil {
		t.Fatal(err)
	}
	getBundle(foreignTokens.Access, "", http.StatusNotFound)
	putBundle(vault, foreignTokens.Access, "If-Match", newETag, "another account", http.StatusPreconditionFailed)
	isolated := preferences(other, get, "", "", http.StatusOK)
	if isolated.Revision != 0 || len(isolated.Values) != 0 {
		t.Fatal("different account could see the operator's preferences")
	}
	firstPreferences := preferencesURL(first.DeviceID, "")
	secondPreferences := preferencesURL(second.DeviceID, "")
	legacyPreferences := "/devices/" + first.DeviceID + "/preferences"
	_, legacyRedirect := request(browser, get, legacyPreferences, nil, "", http.StatusSeeOther)
	if legacyRedirect != firstPreferences {
		t.Fatalf("old device link redirects to %q, want %q", legacyRedirect, firstPreferences)
	}
	noReport, _ := request(browser, get, firstPreferences, nil, "", http.StatusOK)
	if !strings.Contains(noReport, "No report yet") {
		t.Fatal("a device without a report should say so")
	}
	report := func(token, payload string, status int) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, server.URL+"/api/v1/device/preferences", strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := native.Do(req)
		checkResponse(t, res, err, status)
	}
	const shared = `{"syncEnabled":true,"shareLocalValues":true,"modes":{"theme":"sync","fontSize":"keep_local","toastPosition":"device_only","mobileBarShow":"unavailable"},"localValues":{"fontSize":"21","toastPosition":"top-left"}}`
	const private = `{"syncEnabled":false,"shareLocalValues":false,"modes":{"fontSize":"sync","toastPosition":"device_only"},"localValues":{}}`
	report("", shared, http.StatusUnauthorized)
	report(first.Access, strings.Replace(shared, `"shareLocalValues":true`, `"shareLocalValues":false`, 1), http.StatusBadRequest)
	report(first.Access, strings.Replace(shared, `"fontSize":"21"`, `"theme":"dark"`, 1), http.StatusBadRequest)
	report(first.Access, `{"shareLocalValues":true,"modes":{"fileEditorCommand":"device_only"},"localValues":{"fileEditorCommand":"example"}}`, http.StatusBadRequest)
	report(first.Access, shared, http.StatusNoContent)
	shown, _ := request(browser, get, firstPreferences, nil, "", http.StatusOK)
	_, fontRow, _ := strings.Cut(shown, `<tr id="preference-fontSize">`)
	fontRow, _, _ = strings.Cut(fontRow, "</tr>")
	for _, want := range []string{`>18</span>`, `Keep local</td>`, `21</td>`} {
		if !strings.Contains(fontRow, want) {
			t.Fatalf("font size row is missing %q", want)
		}
	}
	for _, want := range []string{"Device to compare", "Account value", "Device sync", "Local value", "Top left", "Unavailable",
		`<option value="` + first.DeviceID + `" selected>`, `<option value="` + second.DeviceID + `">`} {
		if !strings.Contains(shown, want) {
			t.Fatalf("combined preferences view is missing %q", want)
		}
	}
	request(other, get, firstPreferences, nil, "", http.StatusNotFound)
	request(other, get, legacyPreferences, nil, "", http.StatusNotFound)
	stillMissing, _ := request(browser, get, secondPreferences, nil, "", http.StatusOK)
	if !strings.Contains(stillMissing, "No report yet") || strings.Contains(stillMissing, "Top left</td>") {
		t.Fatal("report from one device appeared on another device")
	}
	report(first.Access, private, http.StatusNoContent)
	cleared, _ := request(browser, get, firstPreferences, nil, "", http.StatusOK)
	if strings.Contains(cleared, "Top left</td>") || !strings.Contains(cleared, "Sync paused") {
		t.Fatal("a private replacement should clear local values and show the new sync state")
	}

	otherPage, _ := request(other, http.MethodGet, "/devices", nil, "", http.StatusOK)
	request(other, http.MethodPost, "/devices/"+first.DeviceID+"/remove", url.Values{"csrf": {csrf(otherPage)}}, "", http.StatusNotFound)
	request(native, http.MethodGet, "/api/v1/me", nil, first.Access, http.StatusOK)

	confirm, _ := request(browser, http.MethodGet, "/devices/"+first.DeviceID+"/remove", nil, "", http.StatusOK)
	request(browser, http.MethodPost, "/devices/"+first.DeviceID+"/rename",
		url.Values{"csrf": {csrf(confirm)}, "label": {"Renamed desktop"}}, "", http.StatusSeeOther)
	confirm, _ = request(browser, http.MethodGet, "/devices/"+first.DeviceID+"/remove", nil, "", http.StatusOK)
	if !strings.Contains(confirm, "Renamed desktop") {
		t.Fatal("the confirmation did not name the renamed installation")
	}
	request(browser, http.MethodPost, "/devices/"+first.DeviceID+"/remove", url.Values{"csrf": {csrf(confirm)}}, "", http.StatusSeeOther)
	request(native, http.MethodGet, "/api/v1/me", nil, first.Access, http.StatusUnauthorized)
	refresh(first.Refresh, http.StatusBadRequest)
	getBundle(first.Access, "", http.StatusUnauthorized)
	putBundle(vault, first.Access, "If-Match", newETag, "revoked", http.StatusUnauthorized)
	if body, _ := getBundle(second.Access, oldETag, http.StatusOK); body != "updated opaque data" {
		t.Fatal("revocation affected a different device or modified the bundle")
	}
	preferences(native, get, first.Access, "", http.StatusUnauthorized)
	preferences(native, patch, first.Access, `{"revision":4,"changes":{"theme":"system"}}`, http.StatusUnauthorized)
	remaining := preferences(native, get, second.Access, "", http.StatusOK)
	if remaining.Revision != beforeRemoval.Revision || len(remaining.Values) != len(beforeRemoval.Values) {
		t.Fatal("revoked installation changed preferences")
	}
	request(native, http.MethodGet, "/api/v1/me", nil, second.Access, http.StatusOK)

	report(second.Access, shared, http.StatusNoContent)
	editor, _ := request(browser, get, secondPreferences, nil, "", http.StatusOK)
	for _, want := range []string{`name="revision" value="4"`, `name="value" type="number" value="18"`, "Editor command", "Set in app", "Not set"} {
		if !strings.Contains(editor, want) {
			t.Fatalf("account editor is missing %q", want)
		}
	}
	change := url.Values{"csrf": {csrf(editor)}, "device": {second.DeviceID}, "revision": {"4"}, "original": {preferenceFingerprint("18", true)}, "action": {"save"}, "value": {"20"}}
	const font = "/account/preferences/fontSize"
	request(other, http.MethodPost, font, change, "", http.StatusForbidden)
	request(browser, http.MethodPost, "/account/preferences/fileEditorCommand", change, "", http.StatusNotFound)
	_, savedURL := request(browser, http.MethodPost, font, change, "", http.StatusSeeOther)
	if savedURL != preferencesURL(second.DeviceID, "fontSize") {
		t.Fatalf("saving should return to the selected device, got %q", savedURL)
	}
	saved, _ := request(browser, get, savedURL, nil, "", http.StatusOK)
	if !strings.Contains(saved, "Preference saved.") || !strings.Contains(saved, ">20</span>") ||
		!strings.Contains(saved, "21</td>") {
		t.Fatal("saving an account value should keep the selected device's local value visible")
	}
	change.Set("value", "22")
	conflictPage, _ := request(browser, http.MethodPost, font, change, "", http.StatusConflict)
	if !strings.Contains(conflictPage, `<option value="`+second.DeviceID+`" selected>`) ||
		!strings.Contains(conflictPage, `class="preference-editor" open`) {
		t.Fatal("conflict should keep the selected device and the editor open")
	}

	independent := url.Values{"csrf": {csrf(editor)}, "revision": {"4"}, "original": {preferenceFingerprint("false", true)}, "action": {"save"}, "value": {"true"}}
	request(browser, http.MethodPost, "/account/preferences/compactLayout", independent, "", http.StatusSeeOther)
	snapshot := preferences(browser, get, "", "", http.StatusOK)
	if snapshot.Revision != 6 || snapshot.Values["fontSize"] != "20" || snapshot.Values["compactLayout"] != "true" {
		t.Fatal("account editor overwrote a conflicting value or lost an independent change")
	}
	change.Set("revision", "6")
	change.Set("action", "clear")
	request(browser, http.MethodPost, font, change, "", http.StatusSeeOther)
	snapshot = preferences(browser, get, "", "", http.StatusOK)
	if _, exists := snapshot.Values["fontSize"]; exists {
		t.Fatal("clearing the account value should remove it from the snapshot")
	}

	rotated := refresh(second.Refresh, http.StatusOK)
	if rotated.DeviceID != second.DeviceID || rotated.Refresh == second.Refresh {
		t.Fatal("refresh did not rotate credentials for the original device")
	}
	request(native, http.MethodGet, "/api/v1/me", nil, rotated.Access, http.StatusOK)
	refresh(second.Refresh, http.StatusBadRequest)
	request(native, http.MethodGet, "/api/v1/me", nil, rotated.Access, http.StatusUnauthorized)
	refresh(rotated.Refresh, http.StatusBadRequest)

	signedOut := enroll("Signing out desktop", "approve", true)
	revoke := url.Values{"client_id": {desktopClient}, "token": {signedOut.Refresh}}
	request(native, http.MethodPost, "/oauth/revoke", revoke, "", http.StatusOK)
	request(native, http.MethodPost, "/oauth/revoke", revoke, "", http.StatusOK)
	request(native, http.MethodGet, "/api/v1/me", nil, signedOut.Access, http.StatusUnauthorized)
	refresh(signedOut.Refresh, http.StatusBadRequest)
	report(first.Access, shared, http.StatusUnauthorized)
	request(browser, get, firstPreferences, nil, "", http.StatusNotFound)

}

func deviceTestClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar: jar, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
