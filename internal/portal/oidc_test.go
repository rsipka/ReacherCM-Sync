package portal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
	"golang.org/x/oauth2"
)

type oidcTestCode struct {
	challenge string
	claims    map[string]any
	sign      jose.Signer
}

func TestOptionalOIDC(t *testing.T) {
	db, _ := testStore(t)
	ctx := t.Context()
	const clientID, clientSecret = "sync-test", "test provider secret"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := func(key *ecdsa.PrivateKey) jose.Signer {
		t.Helper()
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	trusted, untrusted := signer(key), signer(otherKey)
	var codes sync.Map
	var exchanges atomic.Int64
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			issuer := "https://" + r.Host
			jsonResponse(w, http.StatusOK, map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
				"id_token_signing_alg_values_supported": []string{"ES256"},
			})
		case "/keys":
			jsonResponse(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Algorithm: "ES256", Use: "sig"}}})
		case "/token":
			exchanges.Add(1)
			actualID, actualSecret, basic := r.BasicAuth()
			if !basic || actualID != url.QueryEscape(clientID) || actualSecret != url.QueryEscape(clientSecret) {
				http.Error(w, "bad client", http.StatusUnauthorized)
				return
			}
			raw, found := codes.LoadAndDelete(r.FormValue("code"))
			if !found {
				http.Error(w, "unknown code", http.StatusBadRequest)
				return
			}
			code := raw.(oidcTestCode)
			if code.challenge != oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) {
				http.Error(w, "bad PKCE verifier", http.StatusBadRequest)
				return
			}
			payload, err := json.Marshal(code.claims)
			if err != nil {
				http.Error(w, "bad claims", http.StatusInternalServerError)
				return
			}
			signed, err := code.sign.Sign(payload)
			if err != nil {
				http.Error(w, "signing failed", http.StatusInternalServerError)
				return
			}
			rawToken, err := signed.CompactSerialize()
			if err != nil {
				http.Error(w, "serialization failed", http.StatusInternalServerError)
				return
			}
			jsonResponse(w, http.StatusOK, map[string]string{
				"access_token": "synthetic-token", "token_type": "Bearer", "id_token": rawToken,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	issuer := idp.URL
	publicURL, _ := url.Parse("http://localhost:8080")
	provider, err := loadOIDC(ctx, OIDCConfig{
		Issuer: issuer, Name: "Test identity provider", ClientID: clientID, ClientSecret: clientSecret,
	}, publicURL, idp.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	passwordHash := hashPassword(testPassword)
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "operator", "same@example.test", passwordHash, "setup", setup); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(ctx, "member", "", passwordHash, "open", ""); err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(NewWithOIDC(db, publicURL, "invite", DefaultVaultMaxBytes, provider))
	defer server.Close()
	disabled := httptest.NewServer(New(db, publicURL, "invite", DefaultVaultMaxBytes))
	defer disabled.Close()
	browser := func() *http.Client {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Client{Jar: jar, Timeout: 6 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	get := func(client *http.Client, origin, path string, status int) string {
		t.Helper()
		res, err := client.Get(origin + path)
		return checkResponse(t, res, err, status)
	}
	post := func(client *http.Client, origin, path string, values url.Values, status int) (*http.Response, string) {
		t.Helper()
		res, err := client.PostForm(origin+path, values)
		return res, checkResponse(t, res, err, status)
	}
	expectFormPolicy := func(client *http.Client, base, path, destination string) {
		t.Helper()
		res, err := client.Get(base + path)
		checkResponse(t, res, err, http.StatusOK)
		want := pagePolicy
		if destination != "" {
			want = strings.Replace(pagePolicy, "form-action 'self'", "form-action 'self' "+destination, 1)
		}
		if got := res.Header.Get("Content-Security-Policy"); got != want {
			t.Fatalf("unexpected form policy for %s: %s", path, got)
		}
	}
	csrf := func(client *http.Client, origin, path string) string {
		t.Helper()
		match := csrfField.FindStringSubmatch(get(client, origin, path, http.StatusOK))
		if len(match) != 2 {
			t.Fatal("CSRF field missing")
		}
		return match[1]
	}
	localSignIn := func(client *http.Client, origin, username string) {
		t.Helper()
		post(client, origin, "/sign-in", url.Values{
			"username": {username}, "password": {testPassword}, "csrf": {csrf(client, origin, "/sign-in")},
		}, http.StatusSeeOther)
		completeTestBrowserMFA(t, db, client, origin)
	}
	authorization := func(client *http.Client, path, form string, parameters url.Values) url.Values {
		t.Helper()
		parameters.Set("csrf", csrf(client, server.URL, form))
		res, _ := post(client, server.URL, path, parameters, http.StatusSeeOther)
		redirect, err := res.Location()
		if err != nil || redirect.String() == "" || redirect.Scheme+"://"+redirect.Host != issuer || redirect.Path != "/authorize" {
			t.Fatalf("unexpected authorization redirect: %v", redirect)
		}
		query := redirect.Query()
		if query.Get("code_challenge_method") != "S256" || query.Get("nonce") == "" ||
			query.Get("scope") != "openid" || query.Get("redirect_uri") != publicURL.String()+"/oidc/callback" {
			t.Fatal("authorization did not use the expected OIDC flow")
		}
		return query
	}
	callback := func(client *http.Client, path string, status int) *http.Response {
		t.Helper()
		res, err := client.Get(server.URL + path)
		checkResponse(t, res, err, status)
		return res
	}
	issue := func(query url.Values, mutate func(map[string]any), signingKey jose.Signer) string {
		t.Helper()
		claims := map[string]any{
			"iss": issuer, "sub": "stable-provider-subject", "aud": clientID, "nonce": query.Get("nonce"),
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			"email": "same@example.test", "email_verified": true,
		}
		if mutate != nil {
			mutate(claims)
		}
		code := store.NewToken()
		codes.Store(code, oidcTestCode{query.Get("code_challenge"), claims, signingKey})
		return "/oidc/callback?" + url.Values{"code": {code}, "state": {query.Get("state")}}.Encode()
	}

	localOnly := browser()
	expectFormPolicy(localOnly, disabled.URL, "/sign-in", "")
	if strings.Contains(get(localOnly, disabled.URL, "/sign-in", http.StatusOK), "/oidc/sign-in") {
		t.Fatal("disabled portal showed the OIDC button")
	}
	post(localOnly, disabled.URL, "/oidc/sign-in", url.Values{}, http.StatusNotFound)
	get(localOnly, disabled.URL, "/oidc/callback", http.StatusNotFound)
	localSignIn(localOnly, disabled.URL, "operator")
	if strings.Contains(get(localOnly, disabled.URL, accountSignInPath, http.StatusOK), "/account/oidc/") {
		t.Fatal("disabled portal showed linking controls")
	}

	guest := browser()
	expectFormPolicy(guest, server.URL, "/sign-in", issuer)
	if !strings.Contains(get(guest, server.URL, "/sign-in", http.StatusOK), "Continue with Test identity provider") {
		t.Fatal("enabled portal did not show its provider")
	}
	post(guest, server.URL, "/oidc/sign-in", url.Values{}, http.StatusForbidden)
	query := authorization(guest, "/oidc/sign-in", "/sign-in", url.Values{})
	callback(guest, issue(query, nil, trusted), http.StatusUnauthorized)
	get(guest, server.URL, "/api/v1/me", http.StatusUnauthorized)

	member := browser()
	localSignIn(member, server.URL, "member")
	expectFormPolicy(member, server.URL, "/devices", "")
	expectFormPolicy(member, server.URL, accountSignInPath, issuer)
	post(member, server.URL, "/account/oidc/link", url.Values{
		"csrf": {csrf(member, server.URL, accountSignInPath)}, "oidc_password": {"wrong password"},
	}, http.StatusForbidden)
	password := func() url.Values { return url.Values{"oidc_password": {testPassword}} }
	query = authorization(member, "/account/oidc/link", accountSignInPath, password())
	linkCallback := issue(query, nil, trusted)
	before := exchanges.Load()
	callback(guest, linkCallback, http.StatusBadRequest)
	if exchanges.Load() != before {
		t.Fatal("callback from another browser reached the provider")
	}
	serverOrigin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	callbackCookies := member.Jar.Cookies(serverOrigin)
	callback(member, linkCallback, http.StatusSeeOther)
	before = exchanges.Load()
	// Recreate the pre-callback cookies so the replay check also tests
	// consumption of the persisted flow, independently of cookie deletion.
	member.Jar.SetCookies(serverOrigin, callbackCookies)
	callback(member, linkCallback, http.StatusBadRequest)
	if exchanges.Load() != before {
		t.Fatal("replaying a consumed callback reached the provider")
	}
	if !strings.Contains(get(member, server.URL, accountSignInPath, http.StatusOK), "Linked to Test identity provider") {
		t.Fatal("account did not show its saved link")
	}
	expectFormPolicy(member, server.URL, accountSignInPath, "")

	operator := browser()
	localSignIn(operator, server.URL, "operator")
	query = authorization(operator, "/account/oidc/link", accountSignInPath, password())
	callback(operator, issue(query, nil, trusted), http.StatusBadRequest)
	approval := store.NewToken()
	query = authorization(guest, "/oidc/sign-in", "/sign-in?request="+approval, url.Values{"request": {approval}})
	loginCallback := issue(query, nil, trusted)
	if res := callback(guest, loginCallback, http.StatusSeeOther); res.Header.Get("Location") != approvalPath(approval) {
		t.Fatal("OIDC sign-in lost the app's device authorization request")
	}
	if me := get(guest, server.URL, "/api/v1/me", http.StatusOK); !strings.Contains(me, `"username":"member"`) {
		t.Fatal("OIDC sign-in did not use the explicitly linked account")
	}
	callback(guest, loginCallback, http.StatusBadRequest)

	for _, test := range []struct {
		name   string
		mutate func(map[string]any)
		sign   jose.Signer
	}{
		{"nonce", func(c map[string]any) { c["nonce"] = store.NewToken() }, trusted},
		{"issuer", func(c map[string]any) { c["iss"] = "https://another.example.test" }, trusted},
		{"audience", func(c map[string]any) { c["aud"] = "other-client" }, trusted},
		{"authorized party", func(c map[string]any) { c["azp"] = "other-client" }, trusted},
		{"expiration", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }, trusted},
		{"signature", nil, untrusted},
	} {
		t.Run(test.name, func(t *testing.T) {
			visitor := browser()
			query := authorization(visitor, "/oidc/sign-in", "/sign-in", url.Values{})
			callback(visitor, issue(query, test.mutate, test.sign), http.StatusUnauthorized)
			get(visitor, server.URL, "/api/v1/me", http.StatusUnauthorized)
		})
	}

	// The same linked identity must complete the admin enrollment gate.
	if err := db.SetServerAdmin(ctx, "member", true); err != nil {
		t.Fatal(err)
	}
	promoted := browser()
	query = authorization(promoted, "/oidc/sign-in", "/sign-in?request="+approval, url.Values{"request": {approval}})
	if res := callback(promoted, issue(query, nil, trusted), http.StatusSeeOther); res.Header.Get("Location") != withApproval(mfaPath, approval) {
		t.Fatal("OIDC sign-in bypassed the admin MFA gate")
	}
	get(promoted, server.URL, "/api/v1/me", http.StatusUnauthorized)
	if err := db.SetServerAdmin(ctx, "member", false); err != nil {
		t.Fatal(err)
	}
	localSignIn(member, server.URL, "member")

	unlink := password()
	unlink.Set("csrf", csrf(member, server.URL, accountSignInPath))
	post(member, server.URL, "/account/oidc/unlink", unlink, http.StatusSeeOther)
	visitor := browser()
	query = authorization(visitor, "/oidc/sign-in", "/sign-in", url.Values{})
	callback(visitor, issue(query, nil, trusted), http.StatusUnauthorized)
	localSignIn(visitor, server.URL, "member")
}
