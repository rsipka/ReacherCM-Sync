package link

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Subprotocol is offered by clients that cannot set an Authorization header
// (browsers); they send the pass as a second subprotocol "pass.<pass>".
const Subprotocol = "reacher-link.v1"

const (
	maxStreamsPerAgent = 256
	readLimit          = 32 << 20
	keepalive          = 25 * time.Second
	recheckInterval    = time.Minute
)

// NetConn disables the WebSocket read limit. Restore it after wrapping
// so it applies to each binary message in both directions of the relay.
func streamConn(ctx context.Context, ws *websocket.Conn, limit int64) net.Conn {
	conn := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	ws.SetReadLimit(limit)
	return conn
}

// ErrAgent is returned by an AgentAuthenticator for an unknown or removed agent.
var ErrAgent = errors.New("unknown agent")

// ErrAgentAddress is returned when an agent connects from an address its
// settings do not allow.
var ErrAgentAddress = errors.New("agent address not allowed")

// AgentIdentity is an authenticated agent and the addresses it may connect from.
type AgentIdentity struct {
	ID       string
	Networks []netip.Prefix // empty allows any address
}

// AgentAuthenticator resolves an agent bearer token to the agent.
type AgentAuthenticator interface {
	AuthenticateAgent(ctx context.Context, token string) (AgentIdentity, error)
}

// Hub pairs client connections with the outbound connections of agents.
// It forwards bytes only; the client and the agent run TLS end to end.
type Hub struct {
	auth        AgentAuthenticator
	passKey     ed25519.PublicKey
	OpenTimeout time.Duration
	// AgentNetworks limits every agent to these source addresses, in
	// addition to each agent's own list. Empty allows any address.
	AgentNetworks []netip.Prefix
	// ClientAddress returns a request's source address, for example from
	// X-Forwarded-For behind trusted proxies. The default is RemoteAddr.
	ClientAddress func(*http.Request) netip.Addr

	mu      sync.Mutex
	agents  map[string]*agentSession
	pending map[string]*pendingStream
	seen    map[string]time.Time
}

type agentSession struct {
	id      string
	send    chan []byte
	cancel  context.CancelFunc
	streams int
	// revoked ends the session's connections when the agent was removed or
	// its address is no longer allowed. A replaced session keeps them.
	revoked context.Context
	revoke  context.CancelFunc
}

type pendingStream struct {
	agent string
	ready chan net.Conn
	done  chan struct{}
}

// NewHub returns a hub that trusts passes signed by passKey.
func NewHub(auth AgentAuthenticator, passKey ed25519.PublicKey) *Hub {
	return &Hub{
		auth: auth, passKey: passKey, OpenTimeout: 10 * time.Second,
		agents: map[string]*agentSession{}, pending: map[string]*pendingStream{}, seen: map[string]time.Time{},
	}
}

// Handler serves the hub's routes under /link/v1/.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /link/v1/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /link/v1/agent", h.agentControl)
	mux.HandleFunc("GET /link/v1/agent/stream/{id}", h.agentStream)
	mux.HandleFunc("GET /link/v1/connect", h.connect)
	return mux
}

// Online reports whether an agent has a control connection to this hub.
func (h *Hub) Online(agent string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.agents[agent] != nil
}

func bearer(r *http.Request) string {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return token
}

func hubError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func (h *Hub) clientAddress(r *http.Request) netip.Addr {
	if h.ClientAddress != nil {
		return h.ClientAddress(r)
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return peer.Addr().WithZone("").Unmap()
}

// checkAgent authenticates an agent token and its source address.
func (h *Hub) checkAgent(ctx context.Context, token string, addr netip.Addr) (string, error) {
	identity, err := h.auth.AuthenticateAgent(ctx, token)
	if err != nil {
		return "", err
	}
	if !addr.IsValid() || !NetworksAllow(h.AgentNetworks, addr) || !NetworksAllow(identity.Networks, addr) {
		return "", ErrAgentAddress
	}
	return identity.ID, nil
}

func (h *Hub) authenticate(w http.ResponseWriter, r *http.Request) (string, string, netip.Addr, bool) {
	token := bearer(r)
	if token == "" {
		hubError(w, http.StatusUnauthorized, "agent_sign_in_required")
		return "", "", netip.Addr{}, false
	}
	addr := h.clientAddress(r)
	agent, err := h.checkAgent(r.Context(), token, addr)
	switch {
	case errors.Is(err, ErrAgent):
		hubError(w, http.StatusUnauthorized, "agent_removed")
	case errors.Is(err, ErrAgentAddress):
		slog.Warn("Refused a Reacher Link agent from an address it may not use", "address", addr.String())
		hubError(w, http.StatusForbidden, "agent_address_not_allowed")
	case err != nil:
		slog.Error("Reacher Link agent check failed", "error_type", "internal")
		hubError(w, http.StatusServiceUnavailable, "unavailable")
	default:
		return agent, token, addr, true
	}
	return "", "", netip.Addr{}, false
}

func (h *Hub) agentControl(w http.ResponseWriter, r *http.Request) {
	agent, token, addr, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	revoked, revoke := context.WithCancel(context.Background())
	session := &agentSession{id: agent, send: make(chan []byte, 64), cancel: cancel, revoked: revoked, revoke: revoke}
	h.mu.Lock()
	if old := h.agents[agent]; old != nil {
		old.cancel()
	}
	h.agents[agent] = session
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		if h.agents[agent] == session {
			delete(h.agents, agent)
		}
		h.mu.Unlock()
		cancel()
	}()
	// Reading handles pings and notices a closed connection.
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}()
	ping := time.NewTicker(keepalive)
	defer ping.Stop()
	recheck := time.NewTicker(recheckInterval)
	defer recheck.Stop()
	for {
		select {
		case <-ctx.Done():
			conn.Close(websocket.StatusGoingAway, "replaced or closed")
			return
		case message := <-session.send:
			write, done := context.WithTimeout(ctx, 10*time.Second)
			err := conn.Write(write, websocket.MessageText, message)
			done()
			if err != nil {
				return
			}
		case <-ping.C:
			pingCtx, done := context.WithTimeout(ctx, 10*time.Second)
			err := conn.Ping(pingCtx)
			done()
			if err != nil {
				return
			}
		case <-recheck.C:
			switch _, err := h.checkAgent(ctx, token, addr); {
			case errors.Is(err, ErrAgent):
				revoke()
				conn.Close(4401, "agent removed")
				return
			case errors.Is(err, ErrAgentAddress):
				revoke()
				conn.Close(4403, "agent address not allowed")
				return
			}
		}
	}
}

func (h *Hub) agentStream(w http.ResponseWriter, r *http.Request) {
	agent, _, _, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	h.mu.Lock()
	stream := h.pending[id]
	if stream != nil && stream.agent == agent {
		delete(h.pending, id)
	} else {
		stream = nil
	}
	h.mu.Unlock()
	if stream == nil {
		hubError(w, http.StatusNotFound, "stream_not_found")
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		close(stream.ready)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go keepAlive(ctx, conn)
	stream.ready <- streamConn(ctx, conn, readLimit)
	<-stream.done
}

func passFromRequest(r *http.Request) (string, bool) {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if found && strings.EqualFold(scheme, "Link-Pass") {
		return token, false
	}
	for _, header := range r.Header.Values("Sec-WebSocket-Protocol") {
		for value := range strings.SplitSeq(header, ",") {
			if pass, ok := strings.CutPrefix(strings.TrimSpace(value), "pass."); ok {
				return pass, true
			}
		}
	}
	return "", false
}

func (h *Hub) connect(w http.ResponseWriter, r *http.Request) {
	token, viaProtocol := passFromRequest(r)
	pass, err := VerifyPass(h.passKey, token, time.Now())
	if err != nil {
		hubError(w, http.StatusUnauthorized, "pass_rejected")
		return
	}
	var random [18]byte
	rand.Read(random[:])
	id := base64.RawURLEncoding.EncodeToString(random[:])
	stream := &pendingStream{agent: pass.Agent, ready: make(chan net.Conn, 1), done: make(chan struct{})}
	defer close(stream.done)
	message, _ := json.Marshal(map[string]string{"type": "open", "stream": id})

	h.mu.Lock()
	now := time.Now()
	for seenID, expires := range h.seen {
		if now.After(expires) {
			delete(h.seen, seenID)
		}
	}
	session := h.agents[pass.Agent]
	status, code := 0, ""
	switch {
	case !h.seen[pass.ID].IsZero():
		status, code = http.StatusConflict, "pass_used"
	case session == nil:
		status, code = http.StatusServiceUnavailable, "agent_offline"
	case session.streams >= maxStreamsPerAgent:
		status, code = http.StatusTooManyRequests, "agent_busy"
	}
	if status == 0 {
		select {
		case session.send <- message:
			h.seen[pass.ID] = time.Unix(pass.Expires, 0)
			h.pending[id] = stream
			session.streams++
		default:
			status, code = http.StatusTooManyRequests, "agent_busy"
		}
	}
	h.mu.Unlock()
	if status != 0 {
		hubError(w, status, code)
		return
	}
	defer func() {
		h.mu.Lock()
		delete(h.pending, id)
		session.streams--
		h.mu.Unlock()
	}()

	var agentConn net.Conn
	select {
	case agentConn = <-stream.ready:
	case <-time.After(h.OpenTimeout):
	case <-r.Context().Done():
		return
	}
	if agentConn == nil {
		hubError(w, http.StatusGatewayTimeout, "agent_did_not_answer")
		return
	}
	defer agentConn.Close()
	// The pass authenticates the client, so browsers on another origin may connect.
	options := &websocket.AcceptOptions{InsecureSkipVerify: true}
	if viaProtocol {
		options.Subprotocols = []string{Subprotocol}
	}
	conn, err := websocket.Accept(w, r, options)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go keepAlive(ctx, conn)
	clientConn := streamConn(ctx, conn, readLimit)
	stop := context.AfterFunc(session.revoked, func() {
		_ = clientConn.Close()
		_ = agentConn.Close()
	})
	defer stop()
	splice(clientConn, agentConn)
}

func keepAlive(ctx context.Context, conn *websocket.Conn) {
	ticker := time.NewTicker(keepalive)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ping, done := context.WithTimeout(ctx, 15*time.Second)
			err := conn.Ping(ping)
			done()
			if err != nil {
				conn.CloseNow()
				return
			}
		}
	}
}
