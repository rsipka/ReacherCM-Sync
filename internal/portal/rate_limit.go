package portal

import (
	"cmp"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

type attemptLimiter struct {
	mu        sync.Mutex
	attempts  map[string]int
	until     time.Time
	perSource int
}

func (l *attemptLimiter) allow(source, username string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if !now.Before(l.until) {
		if l.attempts == nil {
			l.attempts = make(map[string]int)
		}
		clear(l.attempts)
		l.until = now.Add(time.Minute)
	}
	sourceKey := "source:" + source
	if l.attempts[sourceKey] >= cmp.Or(l.perSource, 60) || len(l.attempts) >= 8192 {
		return false
	}
	l.attempts[sourceKey]++
	if username == "" {
		return true
	}
	accountKey := "username:" + username
	if l.attempts[accountKey] >= 10 {
		return false
	}
	l.attempts[accountKey]++
	return true
}

func (p *Portal) allowAttempt(r *http.Request, username string) bool {
	return p.signInAttempts.allow(p.clientAddress(r), username)
}

func (p *Portal) clientAddress(r *http.Request) string {
	return ClientAddress(r, p.settings.defaults.TrustedProxies)
}

// ClientAddress returns the request's client address, read from
// X-Forwarded-For only through the trusted proxies.
func ClientAddress(r *http.Request, trusted []netip.Prefix) string {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip := peer.Addr().WithZone("").Unmap()
	if !trustedProxy(ip, trusted) {
		return ip.String()
	}
	// Walk back through trusted hops only. Values to the left of the
	// first untrusted hop could have been supplied by that hop.
	for _, field := range slices.Backward(r.Header.Values("X-Forwarded-For")) {
		for _, value := range slices.Backward(strings.Split(field, ",")) {
			forwarded, err := netip.ParseAddr(strings.TrimSpace(value))
			if err != nil || forwarded.Zone() != "" {
				return ip.String()
			}
			forwarded = forwarded.Unmap()
			if !trustedProxy(forwarded, trusted) {
				return forwarded.String()
			}
		}
	}
	return ip.String()
}

func trustedProxy(ip netip.Addr, prefixes []netip.Prefix) bool {
	return slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool {
		return prefix.Contains(ip)
	})
}
