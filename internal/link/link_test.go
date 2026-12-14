package link

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestAllowList(t *testing.T) {
	list, err := ParseAllowList(ModeGateway, "192.168.10.0/24:22 # ssh\n10.0.0.5:3389\n\n[fd00::/64]:5900-5905\n10.1.0.0/16:*")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := list.String(), "192.168.10.0/24:22\n10.0.0.5:3389\n[fd00::/64]:5900-5905\n10.1.0.0/16:*"; got != want {
		t.Fatalf("canonical list = %q, want %q", got, want)
	}
	for _, c := range []struct {
		addr string
		port int
		want bool
	}{
		{"192.168.10.7", 22, true}, {"192.168.10.7", 23, false}, {"192.168.11.7", 22, false},
		{"10.0.0.5", 3389, true}, {"::ffff:10.0.0.5", 3389, true}, {"fd00::9", 5903, true}, {"fd00::9", 5906, false},
		{"10.1.200.3", 443, true}, {"127.0.0.1", 22, false},
	} {
		if got := list.Allows(netip.MustParseAddr(c.addr), c.port); got != c.want {
			t.Errorf("Allows(%s, %d) = %v, want %v", c.addr, c.port, got, c.want)
		}
	}
	for _, bad := range []string{"127.0.0.0/8:22", "169.254.169.254:80", "0.0.0.0/1:22", "*:0", "10.0.0.1", "10.0.0.1:0", "10.0.0.1:9-3", "host.example:22", "[fe80::/64]:22", "224.0.0.1:5"} {
		if _, err := ParseAllowList(ModeGateway, bad); err == nil {
			t.Errorf("gateway rule %q was accepted", bad)
		}
	}
	every, err := ParseAllowList(ModeGateway, "*:*")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := every.String(), "0.0.0.0/0:*\n[::/0]:*"; got != want {
		t.Fatalf("*:* = %q, want %q", got, want)
	}
	if again, err := ParseAllowList(ModeGateway, every.String()); err != nil || again.String() != every.String() {
		t.Fatalf("canonical *:* did not parse back: %v %v", again, err)
	}
	for _, c := range []struct {
		addr string
		port int
		want bool
	}{
		{"203.0.113.9", 443, true}, {"10.9.8.7", 22, true}, {"2001:db8::1", 3389, true},
		{"127.0.0.1", 22, false}, {"::1", 22, false}, {"169.254.169.254", 80, false}, {"0.0.0.0", 22, false}, {"224.0.0.1", 5, false},
	} {
		if got := every.Allows(netip.MustParseAddr(c.addr), c.port); got != c.want {
			t.Errorf("*:* Allows(%s, %d) = %v, want %v", c.addr, c.port, got, c.want)
		}
	}
	if err := CheckTarget(ModeGateway, every, "localhost", 22); err == nil {
		t.Fatal("*:* allowed localhost")
	}
	host, err := ParseAllowList(ModeHost, "22\n5900-5901")
	if err != nil || !host.AllowsPort(5901) || host.AllowsPort(80) {
		t.Fatalf("host list %v %v", host, err)
	}
	if err := CheckTarget(ModeHost, host, "localhost", 22); err != nil {
		t.Fatal(err)
	}
	if err := CheckTarget(ModeHost, host, "10.0.0.1", 22); err == nil {
		t.Fatal("host mode allowed another machine")
	}
	if err := CheckTarget(ModeGateway, list, "nas.lan", 22); err != nil {
		t.Fatal("gateway mode must leave host names to the agent:", err)
	}
	if err := CheckTarget(ModeGateway, list, "localhost", 22); err == nil {
		t.Fatal("gateway mode allowed localhost")
	}
}

func TestPassSignature(t *testing.T) {
	key, err := DerivePassKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pass := NewPass(time.Now())
	pass.Agent, pass.Organization, pass.Account, pass.Host, pass.Port = "a", "o", 7, "localhost", 22
	token, err := SignPass(key, pass)
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public().(ed25519.PublicKey)
	if got, err := VerifyPass(public, token, time.Now()); err != nil || got != pass {
		t.Fatalf("VerifyPass = %+v, %v", got, err)
	}
	if _, err := VerifyPass(public, token, time.Now().Add(PassLifetime)); !errors.Is(err, ErrPassExpired) {
		t.Fatalf("expired pass: %v", err)
	}
	tampered := []byte(token)
	if tampered[3] == 'A' {
		tampered[3] = 'B'
	} else {
		tampered[3] = 'A'
	}
	if _, err := VerifyPass(public, string(tampered), time.Now()); !errors.Is(err, ErrPass) {
		t.Fatalf("tampered pass: %v", err)
	}
	other, _ := DerivePassKey(append(make([]byte, 31), 1))
	if _, err := VerifyPass(other.Public().(ed25519.PublicKey), token, time.Now()); !errors.Is(err, ErrPass) {
		t.Fatalf("pass from another server: %v", err)
	}
}

type fakeAuth struct {
	mu       sync.Mutex
	tokens   map[string]string
	networks []netip.Prefix
}

func (f *fakeAuth) AuthenticateAgent(_ context.Context, token string) (AgentIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id := f.tokens[token]; id != "" {
		return AgentIdentity{ID: id, Networks: f.networks}, nil
	}
	return AgentIdentity{}, ErrAgent
}

type linkFixture struct {
	t        *testing.T
	passKey  ed25519.PrivateKey
	agentKey ed25519.PrivateKey
	hub      *httptest.Server
	agent    *Agent
	config   AgentConfig
	mu       sync.Mutex
	removed  bool
}

func newLinkFixture(t *testing.T, mode, allow string, accounts []int64) *linkFixture {
	t.Helper()
	passKey, _ := DerivePassKey(make([]byte, 32))
	_, agentKey, _ := ed25519.GenerateKey(rand.Reader)
	f := &linkFixture{t: t, passKey: passKey, agentKey: agentKey}
	hub := NewHub(&fakeAuth{tokens: map[string]string{"agent-token": "agent-1"}}, passKey.Public().(ed25519.PublicKey))
	hub.OpenTimeout = 5 * time.Second
	f.hub = httptest.NewServer(hub.Handler())
	t.Cleanup(f.hub.Close)
	f.config = AgentConfig{ID: "agent-1", Organization: "org-1", Name: "lab", Mode: mode, Allow: allow,
		PassKey: EncodeKey(passKey.Public().(ed25519.PublicKey)), HubURL: f.hub.URL + "/link", Accounts: accounts}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Path != "/api/v1/link/agent" || r.Header.Get("Authorization") != "Bearer agent-token" || f.removed {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(f.config)
	}))
	t.Cleanup(server.Close)
	f.agent = &Agent{State: AgentState{Server: server.URL, ID: "agent-1", Organization: "org-1", Token: "agent-token", Key: agentKey.Seed()}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.agent.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(5 * time.Second)
	for !hub.Online("agent-1") {
		if time.Now().After(deadline) {
			t.Fatal("agent did not connect to the hub")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return f
}

func (f *linkFixture) pass(account int64, host string, port int, adjust func(*Pass)) string {
	pass := NewPass(time.Now())
	pass.Agent, pass.Organization, pass.Account, pass.Username, pass.Host, pass.Port = "agent-1", "org-1", account, "user", host, port
	if adjust != nil {
		adjust(&pass)
	}
	token, err := SignPass(f.passKey, pass)
	if err != nil {
		f.t.Fatal(err)
	}
	return token
}

func (f *linkFixture) dial(pass string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return DialAgent(ctx, http.DefaultClient, f.hub.URL+"/link", pass, f.agentKey.Public().(ed25519.PublicKey))
}

func echoServer(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(conn, conn); conn.Close() }()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func roundTrip(t *testing.T, conn net.Conn, message string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(message)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(message))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != message {
		t.Fatalf("echo = %q, want %q", got, message)
	}
}

func refusal(err error) string {
	var refused *RefusedError
	if errors.As(err, &refused) {
		return refused.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestHostModeConnection(t *testing.T) {
	port := echoServer(t)
	f := newLinkFixture(t, ModeHost, "1-65535", []int64{7})
	pass := f.pass(7, "localhost", port, nil)
	conn, err := f.dial(pass)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, conn, "hello through the agent")
	big := strings.Repeat("0123456789abcdef", 1<<14)
	roundTrip(t, conn, big)
	conn.Close()

	if _, err := f.dial(pass); err == nil || !strings.Contains(err.Error(), "pass_used") {
		t.Fatalf("second use of a pass: %v", err)
	}
	if _, err := f.dial(f.pass(8, "localhost", port, nil)); refusal(err) != RefuseAccount {
		t.Fatalf("other account: %v", err)
	}
	if _, err := f.dial(f.pass(7, "10.0.0.1", port, nil)); refusal(err) != RefuseTarget {
		t.Fatalf("other machine in host mode: %v", err)
	}
	if _, err := f.dial(f.pass(7, "localhost", port, func(p *Pass) { p.Agent = "agent-2" })); err == nil || !strings.Contains(err.Error(), "agent_offline") {
		t.Fatalf("pass for another agent: %v", err)
	}
	if _, err := f.dial(f.pass(7, "localhost", port, func(p *Pass) { p.Expires = time.Now().Add(-time.Second).Unix() })); err == nil || !strings.Contains(err.Error(), "pass_rejected") {
		t.Fatalf("expired pass: %v", err)
	}
	if _, err := f.dial(f.pass(7, "localhost", port, func(p *Pass) { p.Organization = "org-2" })); refusal(err) != RefusePass {
		t.Fatalf("pass for another organization: %v", err)
	}
	wrongKey, _, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := DialAgent(ctx, http.DefaultClient, f.hub.URL+"/link", f.pass(7, "localhost", port, nil), wrongKey); err == nil || !strings.Contains(err.Error(), "agent key does not match") {
		t.Fatalf("agent with an unexpected key: %v", err)
	}
}

func TestGatewayModeAndRevocation(t *testing.T) {
	port := echoServer(t)
	f := newLinkFixture(t, ModeGateway, "192.0.2.0/24:1-65535", []int64{7})
	// The test network is reached through the loopback echo server.
	f.agent.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		if host != "192.0.2.10" {
			return nil, errors.New("unexpected address " + address)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", itoa(port)))
	}
	f.agent.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "nas.lan":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.10")}, nil
		case "evil.lan":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return nil, errors.New("no such host")
	}
	conn, err := f.dial(f.pass(7, "nas.lan", 22, nil))
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, conn, "gateway")
	if _, err := f.dial(f.pass(7, "evil.lan", 80, nil)); refusal(err) != RefuseTarget {
		t.Fatalf("metadata address through DNS: %v", err)
	}
	if _, err := f.dial(f.pass(7, "198.51.100.1", 22, nil)); refusal(err) != RefuseTarget {
		t.Fatalf("address outside the list: %v", err)
	}
	if _, err := f.dial(f.pass(7, "localhost", port, nil)); refusal(err) != RefuseTarget {
		t.Fatalf("loopback in gateway mode: %v", err)
	}

	// Removing the account's access closes its open connection on the next refresh.
	f.mu.Lock()
	f.config.Accounts = nil
	f.mu.Unlock()
	if err := f.agent.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection stayed open after access was removed: %v", err)
	}
	f.mu.Lock()
	f.removed = true
	f.mu.Unlock()
	if err := f.agent.refresh(context.Background()); !errors.Is(err, ErrAgentRemoved) {
		t.Fatalf("removed agent refresh: %v", err)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestAgentNetworks(t *testing.T) {
	networks, err := ParseNetworks("203.0.113.7, 198.51.100.0/24 # office\n2001:db8::/48\n")
	if err != nil || len(networks) != 3 {
		t.Fatalf("ParseNetworks = %v, %v", networks, err)
	}
	if got := FormatNetworks(networks); got != "203.0.113.7\n198.51.100.0/24\n2001:db8::/48" {
		t.Fatalf("FormatNetworks = %q", got)
	}
	for _, bad := range []string{"example.com", "10.0.0.1/33", "::ffff:10.0.0.0/104"} {
		if _, err := ParseNetworks(bad); err == nil {
			t.Fatalf("ParseNetworks(%q) succeeded", bad)
		}
	}
	if !NetworksAllow(nil, netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("an empty list must allow any address")
	}
	if !NetworksAllow(networks, netip.MustParseAddr("::ffff:198.51.100.9")) || NetworksAllow(networks, netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("NetworksAllow matched wrongly")
	}

	auth := &fakeAuth{tokens: map[string]string{"agent-token": "agent-1"}, networks: networks}
	hub := NewHub(auth, make(ed25519.PublicKey, ed25519.PublicKeySize))
	from := netip.MustParseAddr("192.0.2.1")
	hub.ClientAddress = func(*http.Request) netip.Addr { return from }
	server := httptest.NewServer(hub.Handler())
	defer server.Close()
	status := func() int {
		req, _ := http.NewRequest(http.MethodGet, server.URL+"/link/v1/agent", nil)
		req.Header.Set("Authorization", "Bearer agent-token")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if got := status(); got != http.StatusForbidden {
		t.Fatalf("agent from an unlisted address: HTTP %d", got)
	}
	from = netip.MustParseAddr("203.0.113.7")
	if got := status(); got == http.StatusForbidden || got == http.StatusUnauthorized {
		t.Fatalf("agent from a listed address: HTTP %d", got)
	}
	hub.AgentNetworks = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	if got := status(); got != http.StatusForbidden {
		t.Fatalf("hub-wide list ignored: HTTP %d", got)
	}
}

func TestStreamMessageLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer ws.CloseNow()
		for _, data := range []string{"abcd", "efgh", "123456"} {
			if err := ws.Write(ctx, websocket.MessageBinary, []byte(data)); err != nil {
				t.Error(err)
				return
			}
		}
		_, _, _ = ws.Read(ctx)
	}))
	defer server.Close()
	ws, _, err := websocket.Dial(ctx, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	conn := streamConn(ctx, ws, 4)
	var allowed [8]byte
	if _, err := io.ReadFull(conn, allowed[:]); err != nil || string(allowed[:]) != "abcdefgh" {
		t.Fatalf("limit must apply per message: %v", err)
	}
	if _, err := io.Copy(io.Discard, conn); !errors.Is(err, websocket.ErrMessageTooBig) {
		t.Fatalf("expected the message limit, got %v", err)
	}
}
