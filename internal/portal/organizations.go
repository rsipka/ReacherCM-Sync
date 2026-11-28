package portal

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func (p *Portal) organizations(w http.ResponseWriter, r *http.Request, account store.Account) {
	p.renderOrganizations(w, r, account, "", http.StatusOK)
}

func (p *Portal) renderOrganizations(w http.ResponseWriter, r *http.Request, account store.Account, message string, status int) {
	orgs, err := p.store.Organizations(r.Context(), account.ID)
	if err != nil {
		fail(w, err)
		return
	}
	p.render(w, r, status, page{
		Title: "Organizations", View: "organizations", Session: account.Username, Organizations: orgs, Error: message,
	})
}

func (p *Portal) createOrganization(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if !validLabel(name) {
		p.renderOrganizations(w, r, account, "Enter an organization name of up to 64 characters.", http.StatusBadRequest)
		return
	}
	org, err := p.store.CreateOrganization(r.Context(), account.ID, name)
	if errors.Is(err, store.ErrOrganizationName) {
		p.renderOrganizations(w, r, account, "An organization already uses that name.", http.StatusConflict)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	redirect(w, r, "/organizations/"+org.ID)
}

func (p *Portal) viewOrganization(w http.ResponseWriter, r *http.Request, account store.Account) {
	p.renderOrganization(w, r, account, "")
}

func (p *Portal) renderOrganization(w http.ResponseWriter, r *http.Request, account store.Account, invite string) {
	id := r.PathValue("org")
	if !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	org, members, err := p.store.Organization(r.Context(), id, account.ID)
	if err != nil {
		organizationPageError(w, r, err)
		return
	}
	p.render(w, r, http.StatusOK, page{
		Title: org.Name, View: "organization", Session: account.Username, Organization: org,
		OrgMembers: members, InviteURL: invite,
	})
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
		http.Error(w, "Enter a valid recipient username.", http.StatusBadRequest)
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
	p.renderOrganization(w, r, account, link.String())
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
		http.Error(w, "Too many requests. Try again shortly.", http.StatusTooManyRequests)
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
		redirect(w, r, "/organizations/"+id)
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
		http.Error(w, "Invalid organization member change.", http.StatusBadRequest)
		return
	}
	if role == "remove" {
		role = ""
	}
	if err := p.store.ChangeOrganizationMember(r.Context(), id, account.ID, username, role); err != nil {
		organizationPageError(w, r, err)
		return
	}
	redirect(w, r, "/organizations/"+id)
}

func organizationPageError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrOrganization):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrOrganizationRole):
		http.Error(w, "You do not have permission for this organization action.", http.StatusForbidden)
	case errors.Is(err, store.ErrOrganizationOwner):
		http.Error(w, "The organization owner cannot be removed.", http.StatusConflict)
	case errors.Is(err, store.ErrOrganizationVaultOwner):
		http.Error(w, "Transfer the member's shared vaults before removing them.", http.StatusConflict)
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
			http.Error(w, "Invalid audit page cursor.", http.StatusBadRequest)
			return
		}
	}
	name, events, next, err := p.store.OrganizationAudit(r.Context(), org, account.ID, before)
	if err != nil {
		organizationPageError(w, r, err)
		return
	}
	p.render(w, r, http.StatusOK, page{Title: name + " audit log", View: "organization-audit",
		Session: account.Username, Organization: store.Organization{ID: org}, AuditEvents: events, AuditNext: next})
}
