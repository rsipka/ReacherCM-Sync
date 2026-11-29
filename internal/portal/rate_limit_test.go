package portal

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestRateLimitClientAddress(t *testing.T) {
	p := &Portal{settings: &serverSettings{defaults: SettingsDefaults{TrustedProxies: []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/28"),
		netip.MustParsePrefix("2001:db8:1::10/128"),
	}}}}
	for _, tc := range []struct {
		name, peer string
		forwarded  []string
		want       string
	}{
		{"direct", "198.51.100.1:12345", nil, "198.51.100.1"},
		{"untrusted peer", "198.51.100.1:12345", []string{"203.0.113.1"}, "198.51.100.1"},
		{"trusted peer", "192.0.2.1:12345", []string{"203.0.113.1"}, "203.0.113.1"},
		{"trusted chain", "[2001:db8:1::10]:12345", []string{"203.0.113.2", "192.0.2.2, 192.0.2.3"}, "203.0.113.2"},
		{"stop at untrusted hop", "192.0.2.1:12345", []string{"203.0.113.1, 198.51.100.2, 192.0.2.2"}, "198.51.100.2"},
		{"missing header", "192.0.2.1:12345", nil, "192.0.2.1"},
		{"invalid header", "192.0.2.1:12345", []string{"203.0.113.1, invalid"}, "192.0.2.1"},
		{"only trusted hops", "192.0.2.1:12345", []string{"192.0.2.2"}, "192.0.2.1"},
		{"IPv4-mapped IPv6", "[::ffff:192.0.2.1]:12345", []string{"::ffff:203.0.113.1"}, "203.0.113.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.peer
			for _, field := range tc.forwarded {
				r.Header.Add("X-Forwarded-For", field)
			}
			if got := p.clientAddress(r); got != tc.want {
				t.Fatalf("client address = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRefreshAndSignInHaveSeparateLimits(t *testing.T) {
	p := &Portal{settings: &serverSettings{defaults: SettingsDefaults{TrustedProxies: []netip.Prefix{
		netip.MustParsePrefix("192.0.2.1/32"),
	}}}}
	const firstClient = "198.51.100.1"
	const otherClient = "198.51.100.2"

	tokenStatus := func(client, grant string) int {
		t.Helper()
		form := url.Values{"client_id": {desktopClient}, "grant_type": {grant}}
		r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		r.RemoteAddr = "192.0.2.1:12345"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Forwarded-For", client)
		w := httptest.NewRecorder()
		p.token(w, r)
		if w.Code == http.StatusTooManyRequests && w.Header().Get("Retry-After") != "60" {
			t.Fatal("missing Retry-After on rate-limited token request")
		}
		return w.Code
	}

	for range 60 {
		if !p.signInAttempts.allow(firstClient, "") {
			t.Fatal("sign-in bucket filled before its limit")
		}
	}
	if got := tokenStatus(firstClient, "authorization_code"); got != http.StatusTooManyRequests {
		t.Fatalf("rate-limited client's sign-in status = %d", got)
	}
	if got := tokenStatus(otherClient, "authorization_code"); got != http.StatusBadRequest {
		t.Fatalf("second client's malformed sign-in status = %d; want 400", got)
	}
	if got := tokenStatus(firstClient, "refresh_token"); got != http.StatusBadRequest {
		t.Fatalf("first client's malformed refresh status = %d; want 400 despite sign-in limit", got)
	}
	for range 60 {
		if !p.refreshAttempts.allow(otherClient, "") {
			t.Fatal("refresh bucket filled before its limit")
		}
	}
	if got := tokenStatus(otherClient, "refresh_token"); got != http.StatusTooManyRequests {
		t.Fatalf("rate-limited client's refresh status = %d", got)
	}
	if got := tokenStatus(otherClient, "authorization_code"); got != http.StatusBadRequest {
		t.Fatalf("second client's malformed sign-in status = %d; want 400 despite refresh limit", got)
	}
}

func TestSignInLimitStillAppliesAcrossClientAddresses(t *testing.T) {
	var limiter attemptLimiter
	for range 10 {
		if !limiter.allow("198.51.100.1", "alice") {
			t.Fatal("account bucket filled before its limit")
		}
	}
	if limiter.allow("198.51.100.2", "alice") {
		t.Fatal("changing source bypassed the account limit")
	}
	if !limiter.allow("198.51.100.2", "bob") {
		t.Fatal("one account exhausted the limit for another")
	}
}
