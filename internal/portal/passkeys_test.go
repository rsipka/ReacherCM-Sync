package portal

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
)

func TestPasskeyProviderBindsPublicOrigin(t *testing.T) {
	for _, test := range []struct {
		url, rpID, origin string
	}{
		{"https://SYNC.example.test:443/", "sync.example.test", "https://sync.example.test"},
		{"http://localhost:38080", "localhost", "http://localhost:38080"},
		{"http://127.0.0.1:38080", "", ""},
		{"http://sync.example.test", "", ""},
	} {
		origin, err := url.Parse(test.url)
		if err != nil {
			t.Fatal(err)
		}
		provider := passkeyProvider(origin)
		if test.rpID == "" {
			if provider != nil {
				t.Errorf("passkeys should be unavailable at %s", test.url)
			}
			continue
		}
		if provider == nil || provider.Config.RPID != test.rpID || provider.Config.RPOrigins[0] != test.origin {
			t.Errorf("invalid passkey origin configuration for %s", test.url)
		}
	}
}

func TestPasskeySignInFlowIsBrowserBoundAndSingleUse(t *testing.T) {
	db, _ := testStore(t)
	origin, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, origin, "invite", DefaultVaultMaxBytes))
	t.Cleanup(server.Close)
	browser := func() (*http.Client, string) {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
		response, err := client.Get(server.URL + "/sign-in")
		body := checkResponse(t, response, err, http.StatusOK)
		match := csrfField.FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatal("missing CSRF token")
		}
		return client, match[1]
	}
	first, csrf := browser()
	other, otherCSRF := browser()
	path := server.URL + "/passkeys/sign-in/"
	response, err := first.PostForm(path+"options", nil)
	checkResponse(t, response, err, http.StatusForbidden)
	response, err = first.PostForm(path+"options", url.Values{"csrf": {csrf}})
	body := checkResponse(t, response, err, http.StatusOK)
	var options struct {
		Flow    string                       `json:"flow"`
		Options protocol.CredentialAssertion `json:"options"`
	}
	if err := json.Unmarshal([]byte(body), &options); err != nil {
		t.Fatal(err)
	}
	if options.Flow == "" || len(options.Options.Response.Challenge) == 0 ||
		options.Options.Response.UserVerification != protocol.VerificationRequired || len(options.Options.Response.AllowedCredentials) != 0 {
		t.Fatal("passkey sign-in did not ask for a discoverable, user-verified assertion")
	}
	verify := func(client *http.Client, csrf string, status int) {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, path+"verify", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("X-CSRF-Token", csrf)
		request.Header.Set("X-Passkey-Flow", options.Flow)
		response, err := client.Do(request)
		checkResponse(t, response, err, status)
	}
	verify(other, otherCSRF, http.StatusBadRequest)
	verify(first, "invalid", http.StatusForbidden)
	verify(first, csrf, http.StatusUnauthorized)
	verify(first, csrf, http.StatusBadRequest)
}
