package main

import (
	"net/netip"
	"slices"
	"testing"
)

func TestTrustedProxyPrefixes(t *testing.T) {
	got, err := trustedProxyPrefixes(" 192.0.2.1, 2001:db8:1::a/64, ::ffff:192.0.2.33 ")
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.1/32"),
		netip.MustParsePrefix("2001:db8:1::/64"),
		netip.MustParsePrefix("192.0.2.33/32"),
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("trustedProxyPrefixes = %v, %v; want %v", got, err, want)
	}
	if got, err := trustedProxyPrefixes(""); err != nil || len(got) != 0 {
		t.Fatalf("empty configuration = %v, %v", got, err)
	}
	for _, invalid := range []string{"proxy.example.com", "192.0.2.1:", "192.0.2.1,", "0.0.0.0/0", "::/0", "fe80::1%eth0"} {
		if _, err := trustedProxyPrefixes(invalid); err == nil {
			t.Errorf("accepted invalid value %q", invalid)
		}
	}
}
