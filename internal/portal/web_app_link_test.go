package portal

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestWebAppLinkOnSignIn(t *testing.T) {
	db, _ := testStore(t)
	origin, _ := url.Parse("https://sync.example.com")
	for _, enabled := range []bool{true, false} {
		handler, err := NewWithSettings(t.Context(), db, origin, DefaultVaultMaxBytes, SettingsDefaults{
			Registration: "invite", WebAppEnabled: enabled,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(handler)
		response, err := http.Get(server.URL + "/sign-in")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		server.Close()
		linked := strings.Contains(string(body), `href="https://sync.example.com/web/"`)
		if linked != enabled {
			t.Fatalf("web app enabled %v: link shown %v", enabled, linked)
		}
	}
}
