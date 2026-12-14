package portal

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const organizationsPath = "/organizations"

func (p *Portal) organizations(w http.ResponseWriter, r *http.Request, account store.Account) {
	data := page{OrganizationQuery: strings.TrimSpace(r.URL.Query().Get("q"))}
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		var err error
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 || offset > 1_000_000 {
			localizedError(w, r, "Invalid page offset.", http.StatusBadRequest)
			return
		}
	}
	if data.OrganizationQuery != "" && !validLabel(data.OrganizationQuery) {
		localizedError(w, r, "Search is limited to 64 characters.", http.StatusBadRequest)
		return
	}
	if account.ServerAdmin && r.URL.Query().Get("saved") == "deleted" {
		data.Message = "Organization deleted."
	}
	p.renderOrganizations(w, r, account, http.StatusOK, offset, data)
}

func (p *Portal) renderOrganizations(w http.ResponseWriter, r *http.Request, account store.Account, status, offset int, data page) {
	orgs, err := p.store.OrganizationDirectory(r.Context(), account, data.OrganizationQuery, offset)
	if err != nil {
		fail(w, err)
		return
	}
	data.Title, data.View, data.Session = "Organizations", "organizations", account.Username
	data.OrganizationDirectory = orgs
	if len(orgs) > store.OrganizationPageSize {
		data.OrganizationDirectory = orgs[:store.OrganizationPageSize]
		data.OrganizationNext = offset + store.OrganizationPageSize
	}
	p.render(w, r, status, data)
}

func (p *Portal) createOrganization(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if !validLabel(name) {
		p.renderOrganizations(w, r, account, http.StatusBadRequest, 0, page{Error: "Enter an organization name of up to 64 characters."})
		return
	}
	org, err := p.store.CreateOrganization(r.Context(), account.ID, name)
	if errors.Is(err, store.ErrOrganizationLimit) {
		p.renderOrganizations(w, r, account, http.StatusConflict, 0, page{Error: "Account organization limit reached."})
		return
	}
	if errors.Is(err, store.ErrOrganizationName) {
		p.renderOrganizations(w, r, account, http.StatusConflict, 0, page{Error: "An organization already uses that name."})
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	redirect(w, r, organizationsPath+"/"+org.ID)
}

func (p *Portal) viewOrganization(w http.ResponseWriter, r *http.Request, account store.Account) {
	data := page{OrgSection: "members"}
	if account.ServerAdmin && r.URL.Query().Get("saved") == "renamed" {
		data.Message = "Organization renamed."
	}
	p.renderOrganization(w, r, account, http.StatusOK, data)
}

func (p *Portal) organizationInvitePage(w http.ResponseWriter, r *http.Request, account store.Account) {
	p.renderOrganization(w, r, account, http.StatusOK, page{OrgSection: "invite"})
}

func (p *Portal) organizationAdminPage(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !account.ServerAdmin {
		http.NotFound(w, r)
		return
	}
	data := page{OrgSection: "admin"}
	if r.URL.Query().Get("saved") == "renamed" {
		data.Message = "Organization renamed."
	}
	p.renderOrganization(w, r, account, http.StatusOK, data)
}

func (p *Portal) organizationVaults(w http.ResponseWriter, r *http.Request, account store.Account) {
	p.renderOrganization(w, r, account, http.StatusOK, page{OrgSection: "vaults"})
}

// renderOrganization shows one organization tab. Server administrators who
// are not members only get the administration tab.
func (p *Portal) renderOrganization(w http.ResponseWriter, r *http.Request, account store.Account, status int, data page) {
	id := r.PathValue("org")
	if !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	org, members, err := p.store.Organization(r.Context(), id, account.ID)
	if err != nil && !(account.ServerAdmin && errors.Is(err, store.ErrOrganization)) {
		organizationPageError(w, r, err)
		return
	}
	if data.OrgSection == "" {
		data.OrgSection = "members"
	}
	if account.ServerAdmin {
		summary, err := p.store.AdminOrganization(r.Context(), id)
		if err != nil {
			organizationPageError(w, r, err)
			return
		}
		data.AdminOrganization = &summary
		org.Name = summary.Name
		if org.Role == "" {
			data.OrgSection = "admin"
		}
	}
	switch data.OrgSection {
	case "invite":
		if org.Role != "owner" && org.Role != "admin" {
			organizationPageError(w, r, store.ErrOrganizationRole)
			return
		}
	case "vaults":
		vaults, err := p.store.VaultStatuses(r.Context(), account.ID)
		if err != nil {
			fail(w, err)
			return
		}
		for _, vault := range vaults {
			if vault.OrganizationID == id {
				data.VaultStatuses = append(data.VaultStatuses, vault)
			}
		}
	}
	data.TitleName, data.View, data.Session = org.Name, "organization", account.Username
	data.Organization, data.OrgMembers = org, members
	p.render(w, r, status, data)
}

func (p *Portal) issueOrganizationInvite(w http.ResponseWriter, r *http.Request, account store.Account) {
	id := r.PathValue("org")
	if !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if !p.parseForm(w, r) {
		return
	}
	username := Username(r.PostForm.Get("username"))
	if !usernamePattern.MatchString(username) {
		localizedError(w, r, "Enter a valid recipient username.", http.StatusBadRequest)
		return
	}
	token, err := p.store.IssueOrganizationInvite(r.Context(), id, account.ID, username)
	if err != nil {
		organizationPageError(w, r, err)
		return
	}
	link := *p.publicURL
	link.Path = "/organizations/join"
	link.Fragment = token
	p.renderOrganization(w, r, account, http.StatusOK, page{OrgSection: "invite", InviteURL: link.String()})
}

func (p *Portal) joinOrganizationPage(w http.ResponseWriter, r *http.Request) {
	p.renderOrganizationJoin(w, r, http.StatusOK, "", "", "")
}

func (p *Portal) renderOrganizationJoin(w http.ResponseWriter, r *http.Request, status int, message, username, email string) {
	account, err := p.currentAccount(r)
	if err != nil && !errors.Is(err, store.ErrAccount) {
		fail(w, err)
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), signedInAccountContextKey{}, account))
	p.render(w, r, status, page{
		Title: "Join an organization", View: "join-organization", Session: account.Username,
		TokenRequired: true, Error: message, Username: username, Email: email,
	})
}

func (p *Portal) joinOrganization(w http.ResponseWriter, r *http.Request) {
	if !p.parseForm(w, r) {
		return
	}
	account, err := p.currentAccount(r)
	if err != nil && !errors.Is(err, store.ErrAccount) {
		fail(w, err)
		return
	}
	username := account.Username
	token := r.PostForm.Get("token")
	if !store.ValidToken(token) {
		p.renderOrganizationJoin(w, r, http.StatusBadRequest, "Enter an organization invitation token.", "", "")
		return
	}
	var email, passwordHash string
	if account.ID == 0 {
		username = Username(r.PostForm.Get("username"))
		email = strings.TrimSpace(r.PostForm.Get("email"))
		password := r.PostForm.Get("password")
		if !usernamePattern.MatchString(username) {
			p.renderOrganizationJoin(w, r, http.StatusBadRequest, "Use the username named in the invitation.", "", email)
			return
		}
		if !validOptionalEmail(email) {
			p.renderOrganizationJoin(w, r, http.StatusBadRequest, invalidEmailMessage, username, email)
			return
		}
		if message := passwordError(password); message != "" {
			p.renderOrganizationJoin(w, r, http.StatusBadRequest, message, username, email)
			return
		}
		if !p.allowPasswordWork(w, r, username) {
			return
		}
		defer func() { <-p.passwordSlots }()
		passwordHash = hashPassword(password)
	} else if !p.allowAttempt(r, username) {
		localizedError(w, r, "Too many requests. Try again shortly.", http.StatusTooManyRequests)
		return
	}
	id, err := p.store.RedeemOrganizationInvite(r.Context(), token, username, email, passwordHash, account.ID)
	switch {
	case errors.Is(err, store.ErrGrant):
		p.renderOrganizationJoin(w, r, http.StatusBadRequest, "The invitation is invalid, expired, already used, or for another account.", username, email)
	case errors.Is(err, store.ErrUsername):
		p.renderOrganizationJoin(w, r, http.StatusConflict, "Sign in with the invited account and open the invitation again.", username, email)
	case err != nil:
		fail(w, err)
	case account.ID == 0:
		redirect(w, r, "/sign-in?from=organization")
	default:
		redirect(w, r, organizationsPath+"/"+id)
	}
}

func (p *Portal) changeOrganizationMember(w http.ResponseWriter, r *http.Request, account store.Account) {
	id := r.PathValue("org")
	if !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if !p.parseForm(w, r) {
		return
	}
	username, role := Username(r.PostForm.Get("username")), r.PostForm.Get("role")
	if !usernamePattern.MatchString(username) || (role != "member" && role != "admin" && role != "remove") {
		localizedError(w, r, "Invalid organization member change.", http.StatusBadRequest)
		return
	}
	if role == "remove" {
		role = ""
	}
	if err := p.store.ChangeOrganizationMember(r.Context(), id, account.ID, username, role); err != nil {
		organizationPageError(w, r, err)
		return
	}
	redirect(w, r, organizationsPath+"/"+id)
}

func organizationPageError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrOrganization):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrOrganizationRole):
		localizedError(w, r, "You do not have permission for this organization action.", http.StatusForbidden)
	case errors.Is(err, store.ErrOrganizationOwner):
		localizedError(w, r, "The organization owner cannot be removed.", http.StatusConflict)
	case errors.Is(err, store.ErrOrganizationVaultOwner):
		localizedError(w, r, "Transfer the member's shared vaults before removing them.", http.StatusConflict)
	default:
		fail(w, err)
	}
}

func (p *Portal) organizationAudit(w http.ResponseWriter, r *http.Request, account store.Account) {
	org := r.PathValue("org")
	if !vaultID.MatchString(org) {
		http.NotFound(w, r)
		return
	}
	var before int64
	if cursor := r.URL.Query().Get("before"); cursor != "" {
		var err error
		before, err = strconv.ParseInt(cursor, 10, 64)
		if err != nil || before <= 0 {
			localizedError(w, r, "Invalid audit page cursor.", http.StatusBadRequest)
			return
		}
	}
	organization, _, err := p.store.Organization(r.Context(), org, account.ID)
	if err != nil {
		organizationPageError(w, r, err)
		return
	}
	_, events, next, err := p.store.OrganizationAudit(r.Context(), org, account.ID, before)
	if err != nil {
		organizationPageError(w, r, err)
		return
	}
	p.render(w, r, http.StatusOK, page{TitleName: organization.Name, View: "organization-audit", OrgSection: "audit",
		Session: account.Username, Organization: organization, AuditEvents: events, AuditNext: next})
}
