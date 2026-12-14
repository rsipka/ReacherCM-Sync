package portal

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/link"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

var linkCodeField = regexp.MustCompile(`id="link-code" value="([A-Za-z0-9_-]{43})"`)

func TestReacherLink(t *testing.T) {
	db, _ := testStore(t)
	ctx := t.Context()
	setup, err := db.IssueGrant(ctx, "setup", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hash := hashPassword(testPassword)
	if err := db.CreateAccount(ctx, "owner", "", hash, "setup", setup); err != nil {
		t.Fatal(err)
	}
	settingsKey := make([]byte, 32)
	rand.Read(settingsKey)
	passKey, err := link.DerivePassKey(settingsKey)
	if err != nil {
		t.Fatal(err)
	}
	hub := link.NewHub(LinkHubAuthenticator(db), passKey.Public().(ed25519.PublicKey))
	hubServer := httptest.NewServer(hub.Handler())
	t.Cleanup(hubServer.Close)
	origin, _ := url.Parse("http://localhost:8080")
	handler, err := NewWithSettings(ctx, db, origin, 1024, SettingsDefaults{
		Registration: "invite", LinkPassKey: passKey, LinkHubURL: hubServer.URL + "/link",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	owner := deviceTestClient(t)
	page := func(client *http.Client, path string) string {
		t.Helper()
		res, err := client.Get(server.URL + path)
		return checkResponse(t, res, err, http.StatusOK)
	}
	post := func(client *http.Client, home, path string, fields url.Values, status int) string {
		t.Helper()
		match := csrfField.FindStringSubmatch(page(client, home))
		if len(match) != 2 {
			t.Fatal("form missing CSRF token")
		}
		fields.Set("csrf", match[1])
		res, err := client.PostForm(server.URL+path, fields)
		return checkResponse(t, res, err, status)
	}
	post(owner, "/sign-in", "/sign-in", url.Values{"username": {"owner"}, "password": {testPassword}}, http.StatusSeeOther)
	completeTestBrowserMFA(t, db, owner, server.URL)
	match := csrfField.FindStringSubmatch(page(owner, "/organizations"))
	res, err := owner.PostForm(server.URL+"/organizations", url.Values{"csrf": {match[1]}, "name": {"Example Team"}})
	checkResponse(t, res, err, http.StatusSeeOther)
	org := strings.TrimPrefix(res.Header.Get("Location"), "/organizations/")
	home := "/organizations/" + org + "/link"
	if body := page(owner, "/organizations/"+org); !strings.Contains(body, home) {
		t.Fatal("organization page does not link to its agents")
	}

	// A member without two-factor sign-in.
	invite, err := db.IssueOrganizationInvite(ctx, org, mustAccountID(t, db, "owner"), "member")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.RedeemOrganizationInvite(ctx, invite, "member", "", hash, 0); err != nil {
		t.Fatal(err)
	}

	body := post(owner, home, home, url.Values{"name": {"Lab"}, "mode": {"gateway"}, "access": {"members"}, "allow": {"127.0.0.0/8:22"}}, http.StatusBadRequest)
	if !strings.Contains(body, "Check the allow-list") {
		t.Fatal("loopback rule was not refused")
	}
	body = post(owner, home, home, url.Values{"name": {"Lab"}, "mode": {"host"}, "access": {"members"}, "allow": {"1-65535"}}, http.StatusOK)
	code := linkCodeField.FindStringSubmatch(body)
	if len(code) != 2 {
		t.Fatal("new agent page has no one-time code")
	}
	post(owner, home, home, url.Values{"name": {"Lab"}, "mode": {"host"}, "access": {"members"}, "allow": {"22"}}, http.StatusConflict)

	native := &http.Client{Timeout: 10 * time.Second}
	api := func(method, path, bearer string, payload any, status int) map[string]any {
		t.Helper()
		var reader io.Reader
		if payload != nil {
			data, _ := json.Marshal(payload)
			reader = bytes.NewReader(data)
		}
		req, _ := http.NewRequest(method, server.URL+path, reader)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := native.Do(req)
		text := checkResponse(t, res, err, status)
		var out map[string]any
		_ = json.Unmarshal([]byte(text), &out)
		return out
	}
	if _, err := link.Enroll(ctx, native, server.URL, "wrong-code-wrong-code-wrong-code-wrong-code", "test"); err == nil {
		t.Fatal("enrollment with a wrong code succeeded")
	}
	state, err := link.Enroll(ctx, native, server.URL, code[1], "1.0-test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := link.Enroll(ctx, native, server.URL, code[1], "1.0-test"); err == nil {
		t.Fatal("a one-time code worked twice")
	}
	config := api("GET", "/api/v1/link/agent", state.Token, nil, http.StatusOK)
	if config["mode"] != "host" || config["hub_url"] != hubServer.URL+"/link" || len(config["accounts"].([]any)) != 2 {
		t.Fatalf("agent config = %v", config)
	}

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
	targetPort := listener.Addr().(*net.TCPAddr).Port
	agent := &link.Agent{State: state, Version: "1.0-test", RefreshInterval: 200 * time.Millisecond}
	agentCtx, stopAgent := context.WithCancel(context.Background())
	agentDone := make(chan error, 1)
	go func() { agentDone <- agent.Run(agentCtx) }()
	t.Cleanup(func() { stopAgent(); <-agentDone })
	deadline := time.Now().Add(5 * time.Second)
	for !hub.Online(state.ID) {
		if time.Now().After(deadline) {
			t.Fatal("agent did not reach the hub")
		}
		time.Sleep(10 * time.Millisecond)
	}

	device := func(username string) string {
		t.Helper()
		account, _, err := db.Credentials(ctx, username)
		if err != nil {
			t.Fatal(err)
		}
		const callback = "http://127.0.0.1:35671/oauth/callback"
		challenge, browser := store.NewToken(), store.NewToken()
		id, err := db.BeginAuthorization(ctx, store.Authorization{RedirectURI: callback, Challenge: challenge, Label: "Test", Platform: "Linux"}, browser)
		if err != nil {
			t.Fatal(err)
		}
		_, authCode, err := db.DecideAuthorization(ctx, id, browser, testBrowserSession(t, db, account), account.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := db.ExchangeAuthorization(ctx, authCode, callback, challenge)
		if err != nil {
			t.Fatal(err)
		}
		return tokens.Access
	}
	ownerDevice, memberDevice := device("owner"), device("member")
	list := api("GET", "/api/v1/link/agents", ownerDevice, nil, http.StatusOK)
	agents := list["agents"].([]any)
	if len(agents) != 1 || agents[0].(map[string]any)["id"] != state.ID || agents[0].(map[string]any)["online"] != true {
		t.Fatalf("device agent list = %v", list)
	}
	api("POST", "/api/v1/link/passes", memberDevice, map[string]any{"agent_id": state.ID, "host": "localhost", "port": targetPort}, http.StatusForbidden)
	api("POST", "/api/v1/link/passes", ownerDevice, map[string]any{"agent_id": state.ID, "host": "10.0.0.1", "port": 22}, http.StatusForbidden)
	issued := api("POST", "/api/v1/link/passes", ownerDevice, map[string]any{"agent_id": state.ID, "host": "localhost", "port": targetPort}, http.StatusOK)
	agentKey, err := link.DecodeKey(issued["agent_public_key"].(string), ed25519.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	dial, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := link.DialAgent(dial, native, issued["hub_url"].(string), issued["pass"].(string), agentKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping " + strconv.Itoa(targetPort))); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len("ping "+strconv.Itoa(targetPort)))
	if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != "ping "+strconv.Itoa(targetPort) {
		t.Fatalf("echo through Reacher Link = %q, %v", echo, err)
	}
	if body := page(owner, "/organizations/"+org+"/audit"); !strings.Contains(body, "Lab → localhost:"+strconv.Itoa(targetPort)) {
		t.Fatal("issued pass missing from the audit log")
	}

	// Only admins: the member loses access; the owner keeps it.
	agentsPage := page(owner, home)
	idPattern := regexp.MustCompile(`/link/([0-9a-f-]{36})"`)
	agentID := idPattern.FindStringSubmatch(agentsPage)
	if len(agentID) != 2 || agentID[1] != state.ID {
		t.Fatal("agent edit form missing")
	}
	post(owner, home, home+"/"+state.ID+"/save", url.Values{"name": {"Lab"}, "mode": {"host"}, "access": {"admins"}, "allow": {"1-65535"}}, http.StatusOK)
	config = api("GET", "/api/v1/link/agent", state.Token, nil, http.StatusOK)
	if len(config["accounts"].([]any)) != 1 {
		t.Fatalf("admins-only agent accounts = %v", config["accounts"])
	}
	if out := api("GET", "/api/v1/link/agents", memberDevice, nil, http.StatusOK); len(out["agents"].([]any)) != 0 {
		t.Fatal("member still sees an admins-only agent")
	}
	if out := api("POST", "/api/v1/link/passes", memberDevice, map[string]any{"agent_id": state.ID, "host": "localhost", "port": targetPort}, http.StatusForbidden); out["error"] != "agent_access_denied" {
		t.Fatalf("member pass error = %v", out)
	}

	// Agent addresses: the agent may only check in from listed networks.
	if !strings.Contains(page(owner, home), "from 127.0.0.1") {
		t.Fatal("agent list does not show the agent's last address")
	}
	body = post(owner, home, home+"/"+state.ID+"/save", url.Values{"name": {"Lab"}, "mode": {"host"}, "access": {"admins"}, "allow": {"1-65535"},
		"networks": {"example.com"}}, http.StatusBadRequest)
	if !strings.Contains(body, "Check the agent addresses") || !strings.Contains(body, ">example.com</textarea>") {
		t.Fatal("invalid agent address was not refused on the agent's page with the edit kept")
	}
	if agentPage := page(owner, home+"/"+state.ID); !strings.Contains(agentPage, home+"/"+state.ID+"/remove") || !strings.Contains(agentPage, `aria-current="page">Lab</a>`) {
		t.Fatal("agent page misses its tab or actions")
	}
	if newPage := page(owner, home+"/new"); !strings.Contains(newPage, `action="`+home+`"`) {
		t.Fatal("add agent tab misses its form")
	}
	post(owner, home, home+"/"+state.ID+"/save", url.Values{"name": {"Lab"}, "mode": {"host"}, "access": {"admins"}, "allow": {"1-65535"},
		"networks": {"198.51.100.0/24"}}, http.StatusOK)
	if out := api("GET", "/api/v1/link/agent", state.Token, nil, http.StatusForbidden); out["error"] != "agent_address_not_allowed" {
		t.Fatalf("agent from an unlisted address = %v", out)
	}
	post(owner, home, home+"/"+state.ID+"/save", url.Values{"name": {"Lab"}, "mode": {"host"}, "access": {"admins"}, "allow": {"1-65535"},
		"networks": {"198.51.100.0/24\n127.0.0.1"}}, http.StatusOK)
	api("GET", "/api/v1/link/agent", state.Token, nil, http.StatusOK)
	body = post(owner, home, home, url.Values{"name": {"Office"}, "mode": {"host"}, "access": {"members"}, "allow": {"22"},
		"networks": {"198.51.100.7"}}, http.StatusOK)
	officeCode := linkCodeField.FindStringSubmatch(body)
	if len(officeCode) != 2 {
		t.Fatal("second agent page has no one-time code")
	}
	if _, err := link.Enroll(ctx, native, server.URL, officeCode[1], "1.0-test"); err == nil || !strings.Contains(err.Error(), "agent_address_not_allowed") {
		t.Fatalf("enrollment from an unlisted address: %v", err)
	}

	// Removing the agent stops its token and closes its connections.
	post(owner, home, home+"/"+state.ID+"/remove", url.Values{}, http.StatusOK)
	api("GET", "/api/v1/link/agent", state.Token, nil, http.StatusUnauthorized)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection stayed open after the agent was removed: %v", err)
	}
	select {
	case err := <-agentDone:
		if !errors.Is(err, link.ErrAgentRemoved) {
			t.Fatalf("agent stopped with %v", err)
		}
		agentDone <- err
	case <-time.After(5 * time.Second):
		t.Fatal("removed agent kept running")
	}
}

func mustAccountID(t *testing.T, db *store.Store, username string) int64 {
	t.Helper()
	account, _, err := db.Credentials(t.Context(), username)
	if err != nil {
		t.Fatal(err)
	}
	return account.ID
}
