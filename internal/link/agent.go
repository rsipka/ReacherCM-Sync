package link

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// ErrAgentRemoved means the server no longer knows this agent.
var ErrAgentRemoved = errors.New("this agent was removed from its organization")

// ConfigInterval is how often an agent refreshes its rules from the server.
const ConfigInterval = 30 * time.Second

// AgentState is what an enrolled agent keeps on disk.
type AgentState struct {
	Server       string `json:"server"`
	ID           string `json:"id"`
	Organization string `json:"organization_id"`
	Name         string `json:"name"`
	Token        string `json:"token"`
	Key          []byte `json:"key"` // Ed25519 seed.
}

// AgentConfig is what the server sends an agent on every refresh.
type AgentConfig struct {
	ID           string  `json:"id"`
	Organization string  `json:"organization_id"`
	Name         string  `json:"name"`
	Mode         string  `json:"mode"`
	Allow        string  `json:"allow"`
	PassKey      string  `json:"pass_key"`
	HubURL       string  `json:"hub_url"`
	Accounts     []int64 `json:"accounts"`
}

// EnrollRequest and EnrollResponse are the body of POST /api/v1/link/enroll.
type EnrollRequest struct {
	Code      string `json:"code"`
	PublicKey string `json:"public_key"`
	Hostname  string `json:"hostname"`
	Version   string `json:"version"`
	Platform  string `json:"platform"`
}

type EnrollResponse struct {
	ID           string `json:"id"`
	Organization string `json:"organization_id"`
	Name         string `json:"name"`
	Token        string `json:"token"`
}

// Enroll links this machine to an organization with a one-time code.
func Enroll(ctx context.Context, client *http.Client, server, code, version string) (AgentState, error) {
	server = strings.TrimSuffix(server, "/")
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return AgentState{}, err
	}
	hostname, _ := os.Hostname()
	body, _ := json.Marshal(EnrollRequest{
		Code: strings.TrimSpace(code), PublicKey: EncodeKey(key.Public().(ed25519.PublicKey)),
		Hostname: hostname, Version: version, Platform: runtime.GOOS + "/" + runtime.GOARCH,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server+"/api/v1/link/enroll", bytes.NewReader(body))
	if err != nil {
		return AgentState{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return AgentState{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return AgentState{}, fmt.Errorf("enrollment refused: %s", apiErrorCode(res))
	}
	var answer EnrollResponse
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&answer); err != nil {
		return AgentState{}, err
	}
	return AgentState{Server: server, ID: answer.ID, Organization: answer.Organization, Name: answer.Name,
		Token: answer.Token, Key: key.Seed()}, nil
}

func apiErrorCode(res *http.Response) string {
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 4<<10)).Decode(&body)
	if body.Error == "" {
		return "HTTP " + strconv.Itoa(res.StatusCode)
	}
	return body.Error
}

// Agent carries connections from the hub to the targets its rules allow.
type Agent struct {
	State   AgentState
	Client  *http.Client
	Version string
	Log     *slog.Logger
	// Dial and Resolve default to the system's; tests replace them.
	Dial    func(ctx context.Context, network, address string) (net.Conn, error)
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// RefreshInterval defaults to ConfigInterval.
	RefreshInterval time.Duration

	mu      sync.Mutex
	config  *activeConfig
	streams map[*activeStream]struct{}
	seen    map[string]time.Time
	tls     *tls.Config
	online  bool
}

type activeConfig struct {
	raw      AgentConfig
	allow    AllowList
	passKey  ed25519.PublicKey
	accounts map[int64]bool
}

type activeStream struct {
	account int64
	conn    net.Conn
}

func (a *Agent) logger() *slog.Logger {
	if a.Log != nil {
		return a.Log
	}
	return slog.Default()
}

// Online reports whether the agent has a working control connection.
func (a *Agent) Online() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.online
}

// Config returns the rules the agent applies now.
func (a *Agent) Config() (AgentConfig, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.config == nil {
		return AgentConfig{}, false
	}
	return a.config.raw, true
}

// Run serves until ctx ends or the server removes the agent.
func (a *Agent) Run(ctx context.Context) error {
	if a.Client == nil {
		a.Client = &http.Client{Timeout: 20 * time.Second}
	}
	if a.Dial == nil {
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		a.Dial = dialer.DialContext
	}
	if a.Resolve == nil {
		a.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	tlsConfig, err := AgentTLSConfig(ed25519.NewKeyFromSeed(a.State.Key))
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.tls, a.streams, a.seen = tlsConfig, map[*activeStream]struct{}{}, map[string]time.Time{}
	a.mu.Unlock()

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	for delay := time.Second; ; delay = min(delay*2, 30*time.Second) {
		err := a.refresh(ctx)
		if err == nil {
			break
		}
		if errors.Is(err, ErrAgentRemoved) {
			return err
		}
		a.logger().Warn("Could not reach the Sync server; retrying", "error", err.Error())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	go func() {
		ticker := time.NewTicker(cmp.Or(a.RefreshInterval, ConfigInterval))
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := a.refresh(ctx); errors.Is(err, ErrAgentRemoved) {
					cancel(err)
					return
				} else if err != nil {
					a.logger().Warn("Could not refresh the agent rules", "error", err.Error())
				}
			}
		}
	}()
	for delay := time.Second; ; {
		started := time.Now()
		err := a.control(ctx)
		if cause := context.Cause(ctx); cause != nil {
			a.closeStreams(func(*activeStream) bool { return true })
			if errors.Is(cause, ErrAgentRemoved) {
				return ErrAgentRemoved
			}
			return ctx.Err()
		}
		if time.Since(started) > time.Minute {
			delay = time.Second
		}
		a.logger().Warn("Hub connection lost; reconnecting", "error", fmt.Sprint(err), "in", delay.String())
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
		delay = min(delay*2, 30*time.Second)
	}
}

func (a *Agent) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.State.Server+"/api/v1/link/agent", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.State.Token)
	req.Header.Set("Reacher-Link-Agent", "version="+a.Version+"; platform="+runtime.GOOS+"/"+runtime.GOARCH)
	res, err := a.Client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized {
		return ErrAgentRemoved
	}
	if res.StatusCode != http.StatusOK {
		code := apiErrorCode(res)
		if code == "agent_address_not_allowed" {
			// The server no longer accepts this machine's address, so the
			// connections it approved must not outlive that decision.
			a.closeStreams(func(*activeStream) bool { return true })
			return errors.New("the Sync server does not allow this agent to connect from its current address")
		}
		return fmt.Errorf("server answered %s", code)
	}
	var raw AgentConfig
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&raw); err != nil {
		return err
	}
	allow, err := ParseAllowList(raw.Mode, raw.Allow)
	if err != nil {
		return fmt.Errorf("server sent invalid rules: %w", err)
	}
	passKey, err := DecodeKey(raw.PassKey, ed25519.PublicKeySize)
	if err != nil || raw.HubURL == "" {
		return errors.New("server sent an invalid pass key or hub address")
	}
	accounts := map[int64]bool{}
	for _, id := range raw.Accounts {
		accounts[id] = true
	}
	a.mu.Lock()
	a.config = &activeConfig{raw: raw, allow: allow, passKey: passKey, accounts: accounts}
	a.mu.Unlock()
	// Access removed on the server ends the connections that relied on it.
	a.closeStreams(func(s *activeStream) bool { return !accounts[s.account] })
	return nil
}

func (a *Agent) closeStreams(match func(*activeStream) bool) {
	a.mu.Lock()
	var closing []net.Conn
	for s := range a.streams {
		if match(s) {
			closing = append(closing, s.conn)
		}
	}
	a.mu.Unlock()
	for _, conn := range closing {
		_ = conn.Close()
	}
}

func (a *Agent) hubURL(path string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return strings.TrimSuffix(a.config.raw.HubURL, "/") + path
}

func (a *Agent) control(ctx context.Context) error {
	header := http.Header{"Authorization": {"Bearer " + a.State.Token}}
	dial, cancel := context.WithTimeout(ctx, 20*time.Second)
	conn, res, err := websocket.Dial(dial, a.hubURL("/v1/agent"), &websocket.DialOptions{HTTPClient: a.Client, HTTPHeader: header})
	cancel()
	if err != nil {
		if res != nil && res.StatusCode == http.StatusUnauthorized {
			return errors.New("the hub refused this agent")
		}
		if res != nil && res.StatusCode == http.StatusForbidden {
			return errors.New("the hub does not allow this agent to connect from its current address")
		}
		return err
	}
	defer conn.CloseNow()
	a.setOnline(true)
	defer a.setOnline(false)
	a.logger().Info("Connected to the Reacher Link hub", "agent", a.State.ID)
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			switch websocket.CloseStatus(err) {
			case 4401:
				a.logger().Warn("The hub says this agent was removed")
			case 4403:
				a.logger().Warn("The hub no longer allows this agent's address")
				a.closeStreams(func(*activeStream) bool { return true })
			}
			return err
		}
		var message struct {
			Type   string `json:"type"`
			Stream string `json:"stream"`
		}
		if json.Unmarshal(data, &message) != nil || message.Type != "open" || message.Stream == "" || len(message.Stream) > 64 {
			continue
		}
		go a.serveStream(ctx, message.Stream)
	}
}

func (a *Agent) setOnline(online bool) {
	a.mu.Lock()
	a.online = online
	a.mu.Unlock()
}

func (a *Agent) serveStream(ctx context.Context, id string) {
	header := http.Header{"Authorization": {"Bearer " + a.State.Token}}
	dial, cancel := context.WithTimeout(ctx, 15*time.Second)
	ws, _, err := websocket.Dial(dial, a.hubURL("/v1/agent/stream/"+id), &websocket.DialOptions{HTTPClient: a.Client, HTTPHeader: header})
	cancel()
	if err != nil {
		a.logger().Warn("Could not open a stream from the hub", "error", err.Error())
		return
	}
	ws.SetReadLimit(readLimit)
	streamCtx, stop := context.WithCancel(ctx)
	defer stop()
	go keepAlive(streamCtx, ws)
	a.mu.Lock()
	tlsConfig := a.tls
	a.mu.Unlock()
	conn := tls.Server(websocket.NetConn(streamCtx, ws, websocket.MessageBinary), tlsConfig)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := conn.HandshakeContext(streamCtx); err != nil {
		return
	}
	var request openRequest
	if err := readLine(conn, &request); err != nil {
		return
	}
	pass, target, code := a.authorize(streamCtx, request.Pass)
	if code != "" {
		a.logger().Info("Refused a connection", "reason", code)
		_ = writeLine(conn, openResponse{Error: code})
		return
	}
	upstream, err := a.Dial(streamCtx, "tcp", target)
	if err != nil {
		_ = writeLine(conn, openResponse{Error: RefuseDial})
		return
	}
	if err := writeLine(conn, openResponse{OK: true}); err != nil {
		upstream.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	stream := &activeStream{account: pass.Account, conn: conn}
	a.mu.Lock()
	a.streams[stream] = struct{}{}
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.streams, stream)
		a.mu.Unlock()
	}()
	a.logger().Info("Connection opened", "user", pass.Username, "target", net.JoinHostPort(pass.Host, strconv.Itoa(pass.Port)))
	splice(conn, upstream)
	a.logger().Info("Connection closed", "user", pass.Username, "target", net.JoinHostPort(pass.Host, strconv.Itoa(pass.Port)))
}

// authorize checks a pass against this agent's current rules and returns
// the address to dial, or a refusal code.
func (a *Agent) authorize(ctx context.Context, token string) (Pass, string, string) {
	a.mu.Lock()
	config := a.config
	a.mu.Unlock()
	pass, err := VerifyPass(config.passKey, token, time.Now())
	if err != nil || pass.Agent != a.State.ID || pass.Organization != a.State.Organization {
		return pass, "", RefusePass
	}
	a.mu.Lock()
	now := time.Now()
	for id, expires := range a.seen {
		if now.After(expires) {
			delete(a.seen, id)
		}
	}
	used := !a.seen[pass.ID].IsZero()
	a.seen[pass.ID] = time.Unix(pass.Expires, 0)
	a.mu.Unlock()
	if used {
		return pass, "", RefusePass
	}
	if !config.accounts[pass.Account] {
		return pass, "", RefuseAccount
	}
	port := strconv.Itoa(pass.Port)
	if config.raw.Mode == ModeHost {
		if !IsLocalHost(pass.Host) || !config.allow.AllowsPort(pass.Port) {
			return pass, "", RefuseTarget
		}
		return pass, net.JoinHostPort("127.0.0.1", port), ""
	}
	host := strings.Trim(pass.Host, "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		if !config.allow.Allows(addr, pass.Port) {
			return pass, "", RefuseTarget
		}
		return pass, net.JoinHostPort(addr.Unmap().String(), port), ""
	}
	if !validHostName(host) {
		return pass, "", RefuseTarget
	}
	lookup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := a.Resolve(lookup, host)
	if err != nil || len(addrs) == 0 {
		return pass, "", RefuseDial
	}
	// Dial the checked address itself so a second lookup cannot change it.
	for _, addr := range addrs {
		if config.allow.Allows(addr, pass.Port) {
			return pass, net.JoinHostPort(addr.Unmap().String(), port), ""
		}
	}
	return pass, "", RefuseTarget
}

// DialAgent opens a connection through the hub to the agent named in the pass.
// The returned connection is TLS to the agent, pinned to agentKey.
func DialAgent(ctx context.Context, client *http.Client, hubURL, pass string, agentKey ed25519.PublicKey) (net.Conn, error) {
	header := http.Header{"Authorization": {"Link-Pass " + pass}}
	ws, res, err := websocket.Dial(ctx, strings.TrimSuffix(hubURL, "/")+"/v1/connect", &websocket.DialOptions{HTTPClient: client, HTTPHeader: header})
	if err != nil {
		if res != nil {
			return nil, fmt.Errorf("hub refused the connection: %s", apiErrorCode(res))
		}
		return nil, err
	}
	ws.SetReadLimit(readLimit)
	conn := tls.Client(websocket.NetConn(context.WithoutCancel(ctx), ws, websocket.MessageBinary), PinnedTLSConfig(agentKey))
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	if err := writeLine(conn, openRequest{Pass: pass}); err != nil {
		conn.Close()
		return nil, err
	}
	var answer openResponse
	if err := readLine(conn, &answer); err != nil {
		conn.Close()
		return nil, err
	}
	if !answer.OK {
		conn.Close()
		return nil, &RefusedError{Code: answer.Error}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
