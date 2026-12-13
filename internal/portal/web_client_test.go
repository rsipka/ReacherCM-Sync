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

func TestWebAppSignIn(t *testing.T) {
	db, _ := testStore(t)
	ctx := t.Context()
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "operator", "", hashPassword(testPassword), "setup", setup); err != nil {
		t.Fatal(err)
	}
	origin, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, origin, "invite", 1024))
	t.Cleanup(server.Close)
	browser := deviceTestClient(t)
	native := &http.Client{Timeout: 5 * time.Second}
	request := func(client *http.Client, method, path string, form url.Values, status int) (string, string) {
		t.Helper()
		req, _ := http.NewRequest(method, server.URL+path, strings.NewReader(form.Encode()))
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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
			t.Fatal("missing form token")
		}
		return match[1]
	}
	const callback = "http://localhost:8080/web/oauth/callback"
	verifier, state := store.NewToken(), store.NewToken()
	sum := sha256.Sum256([]byte(verifier))
	start := url.Values{
		"client_id": {webClient}, "response_type": {"code"}, "redirect_uri": {callback}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"device_name": {"Firefox"}, "platform": {"Web"},
	}
	// Only the web app's own callback, and only as a web browser.
	for key, value := range map[string]string{"redirect_uri": "http://127.0.0.1:35671/oauth/callback", "platform": "Linux"} {
		bad := url.Values{}
		for k, v := range start {
			bad[k] = v
		}
		bad.Set(key, value)
		request(browser, http.MethodGet, "/oauth/authorize?"+bad.Encode(), nil, http.StatusBadRequest)
	}
	_, approval := request(browser, http.MethodGet, "/oauth/authorize?"+start.Encode(), nil, http.StatusSeeOther)
	id, _ := url.Parse(approval)
	_, login := request(browser, http.MethodGet, approval, nil, http.StatusSeeOther)
	page, _ := request(browser, http.MethodGet, login, nil, http.StatusOK)
	request(browser, http.MethodPost, "/sign-in", url.Values{"csrf": {csrf(page)}, "request": {id.Query().Get("request")},
		"username": {"operator"}, "password": {testPassword}}, http.StatusSeeOther)
	completeTestBrowserMFA(t, db, browser, server.URL)
	page, _ = request(browser, http.MethodGet, approval, nil, http.StatusOK)
	form := url.Values{"csrf": {csrf(page)}, "request": {id.Query().Get("request")}, "decision": {"approve"}}
	_, location := request(browser, http.MethodPost, "/oauth/authorize", form, http.StatusSeeOther)
	u, err := url.Parse(location)
	if err != nil || u.Scheme+"://"+u.Host+u.Path != callback || u.Query().Get("state") != state {
		t.Fatalf("unexpected callback %q", location)
	}
	exchange := url.Values{"grant_type": {"authorization_code"}, "client_id": {webClient}, "code": {u.Query().Get("code")},
		"redirect_uri": {"http://127.0.0.1:35671/oauth/callback"}, "code_verifier": {verifier}}
	request(native, http.MethodPost, "/oauth/token", exchange, http.StatusBadRequest)
	exchange.Set("redirect_uri", callback)
	body, _ := request(native, http.MethodPost, "/oauth/token", exchange, http.StatusOK)
	var tokens store.DeviceTokens
	if err := json.Unmarshal([]byte(body), &tokens); err != nil || !store.ValidToken(tokens.Refresh) {
		t.Fatal("no web credentials issued")
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {webClient}, "refresh_token": {tokens.Refresh}}
	body, _ = request(native, http.MethodPost, "/oauth/token", refresh, http.StatusOK)
	if err := json.Unmarshal([]byte(body), &tokens); err != nil {
		t.Fatal(err)
	}
	// Without a second factor, a web browser stops working at its next refresh.
	if err := db.ResetBrowserMFA(ctx, "operator"); err != nil {
		t.Fatal(err)
	}
	refresh.Set("refresh_token", tokens.Refresh)
	request(native, http.MethodPost, "/oauth/token", refresh, http.StatusBadRequest)
}
