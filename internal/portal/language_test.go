package portal

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func TestResolveLanguage(t *testing.T) {
	for _, test := range []struct{ preference, browser, want string }{
		{"", "", "en"},
		{"auto", "ja,cs-CZ;q=0.8,en;q=0.7", "cs"},
		{"auto", "es-MX;q=0.6,fr-CA;q=0.9", "fr"},
		{"auto", "zh-Hans-CN", "zh"},
		{"auto", "de;q=0,ja", "en"},
		{"auto", "ja,*;q=0.5", "en"},
		{"auto", "ja, en-US;q=0.7, de;q=0.6", "en"},
		{"de", "cs", "de"},
		{"en", "fr", "en"},
		{"invalid", "it-IT", "it"},
	} {
		if got := resolveLanguage(test.preference, test.browser); got != test.want {
			t.Errorf("resolveLanguage(%q, %q) = %q, want %q", test.preference, test.browser, got, test.want)
		}
	}
}

func TestPortalTranslationCatalogs(t *testing.T) {
	placeholder := regexp.MustCompile(`\{[0-9]+\}`)
	reference := portalMessages["cs"]
	// Page templates use English source text as the lookup key.
	// Every translated catalog should contain the same messages and arguments.
	for locale, messages := range portalMessages {
		if len(messages) != len(reference) {
			t.Errorf("%s has %d messages, want %d", locale, len(messages), len(reference))
		}
		for key := range reference {
			value := messages[key]
			if value == "" {
				t.Errorf("%s is missing %q", locale, key)
				continue
			}
			source := placeholder.FindAllString(key, -1)
			target := placeholder.FindAllString(value, -1)
			slices.Sort(source)
			slices.Sort(target)
			if !slices.Equal(source, target) {
				t.Errorf("%s translation for %q has different placeholders: %q", locale, key, value)
			}
		}
	}
}

func TestPortalLanguagePreference(t *testing.T) {
	db, _ := testStore(t)
	setup, err := db.IssueGrant(t.Context(), "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(t.Context(), "owner", "", hashPassword(testPassword), "setup", setup); err != nil {
		t.Fatal(err)
	}
	publicURL, _ := url.Parse("http://localhost:8080")
	server := httptest.NewServer(New(db, publicURL, "invite", DefaultVaultMaxBytes))
	t.Cleanup(server.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}

	get := func(path, browser, wantLocale, wantText string) string {
		t.Helper()
		request, _ := http.NewRequest(http.MethodGet, server.URL+path, nil)
		request.Header.Set("Accept-Language", browser)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		locale := response.Header.Get("Content-Language")
		vary := response.Header.Get("Vary")
		body := checkResponse(t, response, nil, http.StatusOK)
		if locale != wantLocale || !strings.Contains(vary, "Accept-Language") ||
			!strings.Contains(body, `<html lang="`+wantLocale+`">`) || !strings.Contains(body, wantText) {
			t.Fatalf("%s did not render %q in %s (Content-Language %q, Vary %q)", path, wantText, wantLocale, locale, vary)
		}
		return body
	}
	submit := func(path string, form url.Values, status int) {
		t.Helper()
		response, err := client.PostForm(server.URL+path, form)
		checkResponse(t, response, err, status)
	}
	signIn := func() {
		t.Helper()
		body := get("/sign-in", "cs-CZ, en;q=0.8", "cs", "<h1>Přihlásit se</h1>")
		submit("/sign-in", url.Values{
			"username": {"owner"}, "password": {testPassword}, "csrf": {csrfField.FindStringSubmatch(body)[1]},
		}, http.StatusSeeOther)
		completeTestBrowserMFA(t, db, client, server.URL)
	}

	signIn()
	account := get(accountAppearancePath, "cs-CZ", "cs", "Jazyk portálu")
	if !strings.Contains(account, `value="auto" selected`) {
		t.Fatal("a new account did not default to browser language")
	}
	csrf := csrfField.FindStringSubmatch(account)[1]
	submit("/account/language", url.Values{"language": {"de"}}, http.StatusForbidden)
	submit("/account/language", url.Values{"language": {"unsupported"}, "csrf": {csrf}}, http.StatusBadRequest)
	submit("/account/language", url.Values{"language": {"de"}, "csrf": {csrf}}, http.StatusSeeOther)
	get(accountAppearancePath+"?saved=language", "cs", "de", "Portalsprache gespeichert.")
	get("/devices", "fr-CA", "de", "<h1>Geräte</h1>")

	credentials, _, err := db.Credentials(t.Context(), "owner")
	if err != nil {
		t.Fatal(err)
	}
	prefs, err := db.Preferences(t.Context(), store.PreferenceOwner{AccountID: credentials.ID})
	if err != nil || prefs.Revision != 0 {
		t.Fatalf("portal language modified app preferences: revision %d, error %v", prefs.Revision, err)
	}
	submit("/sign-out", url.Values{"csrf": {csrf}}, http.StatusSeeOther)
	signIn()
	account = get(accountAppearancePath, "cs-CZ", "de", `value="de" lang="de" selected`)
	csrf = csrfField.FindStringSubmatch(account)[1]
	submit("/account/language", url.Values{"language": {"auto"}, "csrf": {csrf}}, http.StatusSeeOther)
	get(accountAppearancePath, "fr-CA", "fr", "Langue du portail")
	get(accountAppearancePath, "ja-JP", "en", "Portal language")
}

func TestLocalizedRichMessageEscapesValues(t *testing.T) {
	data := page{Locale: "en"}
	output := string(data.Rich("Open {0} before {1}.", emphasis("<unsafe>"), "</script>"))
	if output != "Open <strong>&lt;unsafe&gt;</strong> before &lt;/script&gt;." {
		t.Fatalf("unexpected HTML output: %s", output)
	}
}

func TestPortalLanguageHeaderWithoutAccount(t *testing.T) {
	p := &Portal{publicURL: &url.URL{Host: "example.test"}, settings: &serverSettings{}}
	request := httptest.NewRequest(http.MethodGet, "/sign-in", nil)
	request = request.WithContext(context.WithValue(t.Context(), settingsContextKey{}, &runtimeSettings{}))
	response := httptest.NewRecorder()
	p.render(response, request, http.StatusOK, page{Title: "Sign in", View: "sign-in"})
	result := response.Result()
	defer result.Body.Close()
	body, _ := io.ReadAll(result.Body)
	if result.StatusCode != http.StatusOK || result.Header.Get("Content-Language") != "en" ||
		!strings.Contains(string(body), "<h1>Sign in</h1>") {
		t.Fatal("English fallback did not render")
	}
}
