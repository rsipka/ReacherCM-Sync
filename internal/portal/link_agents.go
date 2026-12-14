package portal

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rsipka/ReacherCM-Sync/internal/link"
	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const maxLinkAllowBytes = 16 << 10

type linkAgentsPage struct {
	Enabled   bool
	Agents    []store.LinkAgent
	Members   []store.OrganizationMember
	Code      string
	CodeAgent string
	Server    string
	Draft     store.LinkAgentChange
	// Section is the open Reacher Link tab: agents, new or agent.
	Section string
	// Agent is the agent on its own page; Edit keeps changes that failed to save.
	AgentID string
	Agent   *store.LinkAgent
	Edit    *store.LinkAgentChange
}

func (p *Portal) linkEnabled() bool {
	return len(p.settings.defaults.LinkPassKey) == ed25519.PrivateKeySize
}

func (p *Portal) linkHubURL() string {
	if hub := p.settings.defaults.LinkHubURL; hub != "" {
		return strings.TrimSuffix(hub, "/")
	}
	return p.publicURL.String() + "/link"
}

func (p *Portal) linkAgentsPage(w http.ResponseWriter, r *http.Request, account store.Account) {
	p.renderLinkAgents(w, r, account, http.StatusOK, page{Link: &linkAgentsPage{Section: "agents"}})
}

func (p *Portal) newLinkAgentPage(w http.ResponseWriter, r *http.Request, account store.Account) {
	p.renderLinkAgents(w, r, account, http.StatusOK, page{Link: &linkAgentsPage{Section: "new"}})
}

func (p *Portal) linkAgentPage(w http.ResponseWriter, r *http.Request, account store.Account) {
	id := r.PathValue("id")
	if !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	p.renderLinkAgents(w, r, account, http.StatusOK, page{Link: &linkAgentsPage{Section: "agent", AgentID: id}})
}

func (p *Portal) renderLinkAgents(w http.ResponseWriter, r *http.Request, account store.Account, status int, data page) {
	org := r.PathValue("org")
	if !vaultID.MatchString(org) {
		http.NotFound(w, r)
		return
	}
	organization, members, err := p.store.Organization(r.Context(), org, account.ID)
	if err != nil {
		organizationPageError(w, r, err)
		return
	}
	agents, err := p.store.LinkAgents(r.Context(), org, account.ID)
	if err != nil {
		organizationPageError(w, r, err)
		return
	}
	if data.Link == nil {
		data.Link = &linkAgentsPage{}
	}
	data.Link.Enabled, data.Link.Agents, data.Link.Members, data.Link.Server = p.linkEnabled(), agents, members, p.publicURL.String()
	if data.Link.Draft.Mode == "" {
		data.Link.Draft = store.LinkAgentChange{Mode: link.ModeHost, Access: "members", Allow: "22"}
	}
	switch data.Link.Section {
	case "agent":
		for i := range agents {
			if agents[i].ID == data.Link.AgentID {
				data.Link.Agent = &agents[i]
			}
		}
		if data.Link.Agent == nil {
			http.NotFound(w, r)
			return
		}
		data.Link.CodeAgent = data.Link.Agent.Name
	case "new":
	default:
		data.Link.Section = "agents"
	}
	data.TitleName, data.View, data.OrgSection, data.Session = organization.Name, "link-agents", "agents", account.Username
	data.Organization = organization
	p.render(w, r, status, data)
}

// linkChange reads and checks the agent form.
func linkChange(r *http.Request) (store.LinkAgentChange, string, []any) {
	change := store.LinkAgentChange{
		Name: strings.TrimSpace(r.PostForm.Get("name")), Mode: r.PostForm.Get("mode"), Access: r.PostForm.Get("access"),
	}
	if !validLabel(change.Name) {
		return change, "Enter an agent name of up to 64 characters.", nil
	}
	if !link.ValidMode(change.Mode) || !slices.Contains([]string{"members", "admins", "listed"}, change.Access) {
		return change, "Invalid agent settings.", nil
	}
	allow := r.PostForm.Get("allow")
	change.Allow = allow
	if len(allow) > maxLinkAllowBytes || !utf8.ValidString(allow) {
		return change, "The allow-list is too long.", nil
	}
	list, err := link.ParseAllowList(change.Mode, allow)
	if err != nil {
		return change, "Check the allow-list: {0}", []any{err.Error()}
	}
	change.Allow = list.String()
	networksText := r.PostForm.Get("networks")
	if len(networksText) > 4<<10 || !utf8.ValidString(networksText) {
		return change, "The agent address list is too long.", nil
	}
	change.Networks = networksText
	networks, err := link.ParseNetworks(networksText)
	if err != nil {
		return change, "Check the agent addresses: {0}", []any{err.Error()}
	}
	change.Networks = link.FormatNetworks(networks)
	for field := range strings.FieldsFuncSeq(r.PostForm.Get("members"), func(c rune) bool { return c == ',' || c == '\n' || c == ' ' || c == '\r' }) {
		username := Username(field)
		if !usernamePattern.MatchString(username) || len(change.Members) == 256 {
			return change, "Enter organization member usernames separated by commas.", nil
		}
		if !slices.Contains(change.Members, username) {
			change.Members = append(change.Members, username)
		}
	}
	return change, "", nil
}

// linkAgentError shows a store error on the page the form came from.
func (p *Portal) linkAgentError(w http.ResponseWriter, r *http.Request, account store.Account, err error, form *linkAgentsPage) {
	message := ""
	switch {
	case errors.Is(err, store.ErrLinkAgentName):
		message = "An agent in this organization already uses that name."
	case errors.Is(err, store.ErrLinkAgentLimit):
		message = "This organization has reached its agent limit."
	case errors.Is(err, store.ErrOrganization) && (form.Section == "new" || form.Edit != nil):
		message = "Every listed username must be a member of this organization."
	case errors.Is(err, store.ErrLinkAgent):
		http.NotFound(w, r)
		return
	default:
		organizationPageError(w, r, err)
		return
	}
	p.renderLinkAgents(w, r, account, http.StatusConflict, page{Error: message, Link: form})
}

func (p *Portal) addLinkAgent(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseLimitedForm(w, r, maxLinkAllowBytes+8<<10) {
		return
	}
	if !p.linkEnabled() {
		localizedError(w, r, "Reacher Link needs a settings key on this server.", http.StatusServiceUnavailable)
		return
	}
	change, message, args := linkChange(r)
	if message != "" {
		p.renderLinkAgents(w, r, account, http.StatusBadRequest, page{Error: message, ErrorArgs: args, Link: &linkAgentsPage{Section: "new", Draft: change}})
		return
	}
	id, code, err := p.store.CreateLinkAgent(r.Context(), r.PathValue("org"), account.ID, change)
	if err != nil {
		p.linkAgentError(w, r, account, err, &linkAgentsPage{Section: "new", Draft: change})
		return
	}
	p.renderLinkAgents(w, r, account, http.StatusOK, page{Message: "Agent added. Link it within 15 minutes.",
		Link: &linkAgentsPage{Section: "agent", AgentID: id, Code: code}})
}

func (p *Portal) changeLinkAgent(w http.ResponseWriter, r *http.Request, account store.Account) {
	org, id := r.PathValue("org"), r.PathValue("id")
	if !vaultID.MatchString(org) || !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if !p.parseLimitedForm(w, r, maxLinkAllowBytes+8<<10) {
		return
	}
	switch r.PathValue("action") {
	case "save":
		change, message, args := linkChange(r)
		edit := &linkAgentsPage{Section: "agent", AgentID: id, Edit: &change}
		if message != "" {
			p.renderLinkAgents(w, r, account, http.StatusBadRequest, page{Error: message, ErrorArgs: args, Link: edit})
			return
		}
		if err := p.store.UpdateLinkAgent(r.Context(), org, account.ID, id, change); err != nil {
			p.linkAgentError(w, r, account, err, edit)
			return
		}
		p.renderLinkAgents(w, r, account, http.StatusOK, page{Message: "Agent saved. It applies the change within a minute.",
			Link: &linkAgentsPage{Section: "agent", AgentID: id}})
	case "remove":
		if err := p.store.RemoveLinkAgent(r.Context(), org, account.ID, id); err != nil {
			p.linkAgentError(w, r, account, err, &linkAgentsPage{Section: "agents"})
			return
		}
		p.renderLinkAgents(w, r, account, http.StatusOK, page{Message: "Agent removed. Its connections stop within a minute.",
			Link: &linkAgentsPage{Section: "agents"}})
	case "code":
		if !p.linkEnabled() {
			localizedError(w, r, "Reacher Link needs a settings key on this server.", http.StatusServiceUnavailable)
			return
		}
		code, err := p.store.IssueLinkAgentCode(r.Context(), org, account.ID, id)
		if err != nil {
			p.linkAgentError(w, r, account, err, &linkAgentsPage{Section: "agent", AgentID: id})
			return
		}
		p.renderLinkAgents(w, r, account, http.StatusOK, page{Message: "New code issued. The agent must be linked again within 15 minutes.",
			Link: &linkAgentsPage{Section: "agent", AgentID: id, Code: code}})
	default:
		http.NotFound(w, r)
	}
}

// Agent API

func linkUnavailable(w http.ResponseWriter) {
	jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "link_unavailable"})
}

func shortText(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	for len(value) > limit {
		_, size := utf8.DecodeLastRuneInString(value)
		value = value[:len(value)-size]
	}
	return value
}

// linkAddressCheck tests a request's address against the server-wide and the
// agent's own address lists. A list that no longer parses allows nothing.
func (p *Portal) linkAddressCheck(r *http.Request) (string, store.LinkAddressCheck) {
	address := p.clientAddress(r)
	addr, err := netip.ParseAddr(address)
	return address, func(text string) bool {
		networks, parseErr := link.ParseNetworks(text)
		return err == nil && parseErr == nil &&
			link.NetworksAllow(p.settings.defaults.LinkAgentNetworks, addr) && link.NetworksAllow(networks, addr)
	}
}

func linkAddressRefused(w http.ResponseWriter, address string) {
	slog.Warn("Refused a Reacher Link agent from an address it may not use", "address", address)
	jsonResponse(w, http.StatusForbidden, map[string]string{"error": "agent_address_not_allowed"})
}

func (p *Portal) enrollLinkAgent(w http.ResponseWriter, r *http.Request) {
	if !p.linkEnabled() {
		linkUnavailable(w)
		return
	}
	if !p.linkEnrollAttempts.allow(p.clientAddress(r), "") {
		w.Header().Set("Retry-After", "60")
		jsonResponse(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
		return
	}
	var request link.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&request); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	key, err := link.DecodeKey(request.PublicKey, ed25519.PublicKeySize)
	if err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_public_key"})
		return
	}
	address, allowed := p.linkAddressCheck(r)
	agent, token, err := p.store.EnrollLinkAgent(r.Context(), strings.TrimSpace(request.Code), key,
		shortText(request.Hostname, 128), shortText(request.Version, 64), shortText(request.Platform, 64), address, allowed)
	if errors.Is(err, store.ErrLinkCode) {
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "invalid_or_expired_code"})
		return
	}
	if errors.Is(err, store.ErrLinkAgentAddress) {
		linkAddressRefused(w, address)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, link.EnrollResponse{ID: agent.ID, Organization: agent.Organization, Name: agent.Name, Token: token})
}

func agentHeader(value, key string) string {
	for part := range strings.SplitSeq(value, ";") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(part), key+"="); ok {
			return shortText(v, 64)
		}
	}
	return ""
}

func (p *Portal) linkAgentConfig(w http.ResponseWriter, r *http.Request) {
	if !p.linkEnabled() {
		linkUnavailable(w)
		return
	}
	token := deviceBearer(r)
	header := r.Header.Get("Reacher-Link-Agent")
	address, allowed := p.linkAddressCheck(r)
	agent, accounts, err := p.store.LinkAgentConfig(r.Context(), token, agentHeader(header, "version"), agentHeader(header, "platform"),
		address, allowed)
	if errors.Is(err, store.ErrLinkAgent) {
		w.Header().Set("WWW-Authenticate", `Bearer`)
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "agent_removed"})
		return
	}
	if errors.Is(err, store.ErrLinkAgentAddress) {
		linkAddressRefused(w, address)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, link.AgentConfig{
		ID: agent.ID, Organization: agent.Organization, Name: agent.Name, Mode: agent.Mode, Allow: agent.Allow,
		PassKey: link.EncodeKey(p.settings.defaults.LinkPassKey.Public().(ed25519.PublicKey)), HubURL: p.linkHubURL(), Accounts: accounts,
	})
}

// Device API

type deviceLinkAgent struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	OrganizationID   string     `json:"organization_id"`
	OrganizationName string     `json:"organization_name"`
	Mode             string     `json:"mode"`
	Allow            string     `json:"allow"`
	PublicKey        string     `json:"public_key"`
	Online           bool       `json:"online"`
	LastSeen         *time.Time `json:"last_seen,omitempty"`
}

func linkDeviceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrDeviceToken):
		vaultUnauthorized(w)
	case errors.Is(err, store.ErrLinkAgent):
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "agent_not_found"})
	case errors.Is(err, store.ErrLinkAccess):
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "agent_access_denied"})
	case errors.Is(err, store.ErrLinkTwoFactor):
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "two_factor_required"})
	case errors.Is(err, store.ErrLinkAgentInactive):
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "agent_not_linked"})
	default:
		fail(w, err)
	}
}

func (p *Portal) listLinkAgents(w http.ResponseWriter, r *http.Request) {
	if !p.linkEnabled() {
		linkUnavailable(w)
		return
	}
	token := deviceBearer(r)
	if token == "" {
		vaultUnauthorized(w)
		return
	}
	agents, err := p.store.DeviceLinkAgents(r.Context(), token)
	if err != nil {
		linkDeviceError(w, err)
		return
	}
	views := make([]deviceLinkAgent, 0, len(agents))
	for _, agent := range agents {
		views = append(views, deviceLinkAgent{ID: agent.ID, Name: agent.Name, OrganizationID: agent.Organization,
			OrganizationName: agent.OrganizationN, Mode: agent.Mode, Allow: agent.Allow, PublicKey: link.EncodeKey(agent.PublicKey),
			Online: agent.Online(), LastSeen: agent.LastSeen})
	}
	jsonResponse(w, http.StatusOK, map[string]any{"agents": views, "hub_url": p.linkHubURL()})
}

type linkPassRequest struct {
	Agent string `json:"agent_id"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
}

type linkPassResponse struct {
	Pass           string    `json:"pass"`
	HubURL         string    `json:"hub_url"`
	AgentPublicKey string    `json:"agent_public_key"`
	ExpiresAt      time.Time `json:"expires_at"`
}

func (p *Portal) issueLinkPass(w http.ResponseWriter, r *http.Request) {
	if !p.linkEnabled() {
		linkUnavailable(w)
		return
	}
	token := deviceBearer(r)
	if token == "" {
		vaultUnauthorized(w)
		return
	}
	var request linkPassRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err != nil || json.Unmarshal(body, &request) != nil || !vaultID.MatchString(request.Agent) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	request.Host = strings.TrimSpace(request.Host)
	grant, err := p.store.AuthorizeLinkPass(r.Context(), token, request.Agent)
	if err != nil {
		linkDeviceError(w, err)
		return
	}
	list, err := link.ParseAllowList(grant.Agent.Mode, grant.Agent.Allow)
	if err != nil || link.CheckTarget(grant.Agent.Mode, list, request.Host, request.Port) != nil {
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "target_not_allowed"})
		return
	}
	pass := link.NewPass(time.Now())
	pass.Agent, pass.Organization, pass.Account, pass.Username = grant.Agent.ID, grant.Agent.Organization, grant.Account.ID, grant.Account.Username
	pass.Device, pass.Host, pass.Port = grant.Device, request.Host, request.Port
	signed, err := link.SignPass(p.settings.defaults.LinkPassKey, pass)
	if err != nil {
		fail(w, err)
		return
	}
	subject := grant.Agent.Name + " → " + net.JoinHostPort(request.Host, strconv.Itoa(request.Port))
	if err := p.store.RecordLinkPass(r.Context(), grant.Agent.Organization, grant.Account.ID, subject); err != nil {
		fail(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, linkPassResponse{Pass: signed, HubURL: p.linkHubURL(),
		AgentPublicKey: link.EncodeKey(grant.Agent.PublicKey), ExpiresAt: time.Unix(pass.Expires, 0).UTC()})
}

type linkFormView struct {
	Page                     *page
	ID, Name, Mode, Access   string
	Allow, Networks, Members string
}

func linkForm(data *page, id, name, mode, access, allow, networks string, members []string) linkFormView {
	return linkFormView{Page: data, ID: id, Name: name, Mode: mode, Access: access, Allow: allow, Networks: networks,
		Members: strings.Join(members, ", ")}
}

type linkStatusView struct {
	Page  *page
	Agent store.LinkAgent
}

func linkStatus(data *page, agent store.LinkAgent) linkStatusView {
	return linkStatusView{Page: data, Agent: agent}
}

type linkHubAuth struct{ store *store.Store }

func (a linkHubAuth) AuthenticateAgent(ctx context.Context, token string) (link.AgentIdentity, error) {
	id, text, err := a.store.AuthenticateLinkAgent(ctx, token)
	if errors.Is(err, store.ErrLinkAgent) {
		return link.AgentIdentity{}, link.ErrAgent
	}
	if err != nil {
		return link.AgentIdentity{}, err
	}
	networks, err := link.ParseNetworks(text)
	if err != nil {
		return link.AgentIdentity{}, link.ErrAgentAddress
	}
	return link.AgentIdentity{ID: id, Networks: networks}, nil
}

// LinkHubAuthenticator lets a hub check agent tokens against the database.
func LinkHubAuthenticator(s *store.Store) link.AgentAuthenticator { return linkHubAuth{store: s} }
