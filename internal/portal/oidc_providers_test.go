package portal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
	"golang.org/x/oauth2"
)

type oidcProviderTransport func(*http.Request) (*http.Response, error)

func (transport oidcProviderTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return transport(r)
}

func TestGoogleAndAppleOIDC(t *testing.T) {
	db, _ := testStore(t)
	ctx := t.Context()
	hash := setupEmailTestAdmin(t, db)
	if err := db.CreateAccount(ctx, "member", "", hash, "open", ""); err != nil {
		t.Fatal(err)
	}

	appleKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(appleKey)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "apple.p8")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}), 0600); err != nil {
		t.Fatal(err)
	}
	appleConfig := AppleOIDCConfig{ClientID: "com.example.sync", TeamID: "TESTTEAM01", KeyID: "TESTKEY001", PrivateKeyFile: keyFile}
	googleConfig := GoogleOIDCConfig{ClientID: "google-test-client", ClientSecret: "google-test-secret"}
	origin, err := url.Parse("https://sync.example.test")
	if err != nil {
		t.Fatal(err)
	}

	identityKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const signingKeyID = "test-provider-signing-key"
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: identityKey}, (&jose.SignerOptions{}).WithHeader("kid", signingKeyID))
	if err != nil {
		t.Fatal(err)
	}
	type authorizationCode struct {
		issuer, nonce, challenge string
	}
	var codes sync.Map
	jsonResponse := func(status int, data any) (*http.Response, error) {
		payload, err := json.Marshal(data)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: status, Status: http.StatusText(status),
			Header: http.Header{"Content-Type": {"application/json"}},
			Body:   io.NopCloser(strings.NewReader(string(payload))),
		}, nil
	}
	transport := oidcProviderTransport(func(r *http.Request) (*http.Response, error) {
		issuer := r.URL.Scheme + "://" + r.URL.Host
		if issuer != appleOIDCIssuer && issuer != googleOIDCIssuer {
			t.Errorf("unexpected provider request: %s", r.URL.Host)
			return jsonResponse(http.StatusNotFound, nil)
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			return jsonResponse(http.StatusOK, map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/keys":
			return jsonResponse(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
				Key: &identityKey.PublicKey, KeyID: signingKeyID, Algorithm: "RS256", Use: "sig",
			}}})
		case "/token":
			if err := r.ParseForm(); err != nil {
				return nil, err
			}
			record, exists := codes.LoadAndDelete(r.Form.Get("code"))
			if !exists || record.(authorizationCode).issuer != issuer || r.Form.Get("grant_type") != "authorization_code" {
				t.Error("a callback sent the wrong code or grant to the provider")
				return jsonResponse(http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			}
			code := record.(authorizationCode)
			clientID := googleConfig.ClientID
			kind := oidcGoogle
			if issuer == appleOIDCIssuer {
				kind = oidcApple
				clientID = appleConfig.ClientID
				if !validTestAppleSecret(r.Form.Get("client_secret"), appleConfig, &appleKey.PublicKey) ||
					r.Header.Get("Authorization") != "" || r.Form.Get("client_id") != clientID || r.Form.Has("code_verifier") {
					t.Error("Apple exchange did not use the signed form credential")
					return jsonResponse(http.StatusBadRequest, map[string]string{"error": "invalid_client"})
				}
			} else {
				user, password, basic := r.BasicAuth()
				if !basic || user != clientID || password != googleConfig.ClientSecret ||
					oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != code.challenge {
					t.Error("Google exchange did not verify the configured client and PKCE")
					return jsonResponse(http.StatusBadRequest, map[string]string{"error": "invalid_client"})
				}
			}
			if r.Form.Get("redirect_uri") != origin.String()+kind.path("/oidc", "callback") {
				t.Error("the exchange did not use the provider's registered callback")
				return jsonResponse(http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			}
			idToken, err := jwt.Signed(signer).Claims(map[string]any{
				"iss": issuer, "sub": "stable-provider-subject", "aud": clientID,
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "nonce": code.nonce,
			}).Serialize()
			if err != nil {
				return nil, err
			}
			return jsonResponse(http.StatusOK, map[string]string{"access_token": "synthetic", "token_type": "Bearer", "id_token": idToken})
		default:
			return jsonResponse(http.StatusNotFound, nil)
		}
	})

	google, err := loadGoogleOIDC(ctx, googleConfig, origin, transport)
	if err != nil {
		t.Fatal(err)
	}
	apple, err := loadAppleOIDC(ctx, appleConfig, origin, transport)
	if err != nil {
		t.Fatal(err)
	}
	settings := &serverSettings{defaults: SettingsDefaults{Registration: "invite"}}
	settings.current.Store(&runtimeSettings{registration: "invite", namedOIDC: [2]*OIDCProvider{google, apple}})
	server := httptest.NewTLSServer(newPortal(db, origin, DefaultVaultMaxBytes, settings))
	defer server.Close()
	browser := func() *http.Client {
		b := deviceTestClient(t)
		b.Transport = server.Client().Transport
		return b
	}
	get := func(client *http.Client, path string, status int) (*http.Response, string) {
		t.Helper()
		res, err := client.Get(server.URL + path)
		return res, checkResponse(t, res, err, status)
	}
	post := func(client *http.Client, path string, values url.Values, status int) *http.Response {
		t.Helper()
		res, err := client.PostForm(server.URL+path, values)
		checkResponse(t, res, err, status)
		return res
	}
	csrf := func(client *http.Client, path string) string {
		t.Helper()
		_, page := get(client, path, http.StatusOK)
		match := csrfField.FindStringSubmatch(page)
		if len(match) != 2 {
			t.Fatal("missing CSRF token")
		}
		return match[1]
	}
	begin := func(client *http.Client, provider *OIDCProvider, linking bool, request string) url.Values {
		t.Helper()
		path, page := provider.kind.path("/oidc", "sign-in"), "/sign-in"
		form := url.Values{"request": {request}}
		if linking {
			path, page = provider.kind.path("/account/oidc", "link"), accountSignInPath
			form.Set("oidc_password", testPassword)
		}
		form.Set("csrf", csrf(client, page))
		res := post(client, path, form, http.StatusSeeOther)
		location, err := res.Location()
		if err != nil || location.Scheme+"://"+location.Host != provider.issuer || location.Path != "/authorize" {
			t.Fatal("the selected provider did not receive the authorization redirect")
		}
		query := location.Query()
		if !store.ValidToken(query.Get("state")) || !store.ValidToken(query.Get("nonce")) ||
			query.Get("redirect_uri") != provider.oauth.RedirectURL || query.Get("response_type") != "code" {
			t.Fatal("the authorization request omitted required state, nonce, or callback")
		}
		if provider.kind == oidcApple {
			if query.Get("response_mode") != "query" || query.Has("scope") || query.Has("code_challenge") {
				t.Fatal("Apple did not use a code-only query callback")
			}
		} else if query.Get("code_challenge_method") != "S256" || query.Get("scope") != "openid" {
			t.Fatal("Google authorization omitted OpenID scope or S256")
		}
		return query
	}
	issue := func(provider *OIDCProvider, query url.Values, nonce string) string {
		t.Helper()
		code := store.NewToken()
		codes.Store(code, authorizationCode{provider.issuer, nonce, query.Get("code_challenge")})
		return "?" + url.Values{"state": {query.Get("state")}, "code": {code}}.Encode()
	}

	guest := browser()
	signIn, form := get(guest, "/sign-in", http.StatusOK)
	if !strings.Contains(form, "Continue with Google") || !strings.Contains(form, "Continue with Apple") ||
		!strings.Contains(signIn.Header.Get("Content-Security-Policy"), "form-action 'self' "+googleOIDCIssuer+" "+appleOIDCIssuer) {
		t.Fatal("sign-in did not show both provider buttons and their form destinations")
	}
	member := browser()
	post(member, "/sign-in", url.Values{"csrf": {csrf(member, "/sign-in")}, "username": {"member"}, "password": {testPassword}}, http.StatusSeeOther)
	get(guest, "/oidc/unconfigured/callback", http.StatusNotFound)

	googleLink := begin(member, google, true, "")
	appleLink := begin(member, apple, true, "")
	googleCallback := issue(google, googleLink, googleLink.Get("nonce"))
	appleCallback := issue(apple, appleLink, appleLink.Get("nonce"))
	get(member, "/oidc/apple/callback"+googleCallback, http.StatusBadRequest)
	get(member, "/oidc/google/callback"+googleCallback, http.StatusSeeOther)
	get(member, "/oidc/apple/callback"+appleCallback, http.StatusSeeOther)
	get(member, "/oidc/apple/callback"+appleCallback, http.StatusBadRequest)
	_, linked := get(member, accountSignInPath, http.StatusOK)
	if !strings.Contains(linked, "Linked to Google.") || !strings.Contains(linked, "Linked to Apple.") {
		t.Fatal("linking one provider replaced the other")
	}

	for _, provider := range []*OIDCProvider{google, apple} {
		t.Run(provider.name, func(t *testing.T) {
			client := browser()
			request := store.NewToken()
			query := begin(client, provider, false, request)
			res, _ := get(client, provider.kind.path("/oidc", "callback")+issue(provider, query, query.Get("nonce")), http.StatusSeeOther)
			if res.Header.Get("Location") != approvalPath(request) {
				t.Fatal("provider sign-in lost the device enrollment request")
			}
			if _, identity := get(client, "/api/v1/me", http.StatusOK); !strings.Contains(identity, `"username":"member"`) {
				t.Fatal("the provider did not sign in to its explicitly linked account")
			}
		})
	}
	badNonce := begin(guest, apple, false, "")
	get(guest, "/oidc/apple/callback"+issue(apple, badNonce, store.NewToken()), http.StatusUnauthorized)
	get(guest, "/api/v1/me", http.StatusUnauthorized)

	operator := browser()
	post(operator, "/sign-in", url.Values{"csrf": {csrf(operator, "/sign-in")}, "username": {"operator"}, "password": {testPassword}}, http.StatusSeeOther)
	completeTestBrowserMFA(t, db, operator, server.URL)
	post(operator, "/admin/settings/registration", url.Values{
		"csrf": {csrf(operator, "/admin/settings/registration")}, "current_password": {testPassword},
		"revision": {"0"}, "registration": {"open"},
	}, http.StatusSeeOther)
	_, form = get(guest, "/sign-in", http.StatusOK)
	if !strings.Contains(form, "Continue with Google") || !strings.Contains(form, "Continue with Apple") {
		t.Fatal("saving portal settings disabled a deployment provider")
	}
}

func validTestAppleSecret(raw string, config AppleOIDCConfig, key *ecdsa.PublicKey) bool {
	secret, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(secret.Headers) != 1 || secret.Headers[0].KeyID != config.KeyID {
		return false
	}
	var claims jwt.Claims
	if err := secret.Claims(key, &claims); err != nil || claims.IssuedAt == nil || claims.Expiry == nil {
		return false
	}
	return claims.Validate(jwt.Expected{
		Issuer: config.TeamID, Subject: config.ClientID, AnyAudience: jwt.Audience{appleOIDCIssuer}, Time: time.Now(),
	}) == nil && claims.Expiry.Time().Sub(claims.IssuedAt.Time()) == 5*time.Minute
}
