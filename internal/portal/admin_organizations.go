package portal

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const adminOrganizationsPath = "/admin/organizations"

func (p *Portal) adminOrganizations(w http.ResponseWriter, r *http.Request, account store.Account) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		var err error
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 || offset > 1_000_000 {
			http.Error(w, "Invalid page offset.", http.StatusBadRequest)
			return
		}
	}
	if query != "" && !validLabel(query) {
		http.Error(w, "Search is limited to 64 characters.", http.StatusBadRequest)
		return
	}
	orgs, err := p.store.AdminOrganizations(r.Context(), query, offset)
	if err != nil {
		fail(w, err)
		return
	}
	data := page{Title: "All organizations", View: "admin-organizations", Session: account.Username, AdminOrganizations: orgs, OrganizationQuery: query}
	if len(orgs) > store.AdminOrganizationPageSize {
		data.AdminOrganizations = orgs[:store.AdminOrganizationPageSize]
		data.OrganizationNext = offset + store.AdminOrganizationPageSize
	}
	if r.URL.Query().Get("saved") == "deleted" {
		data.Message = "Organization deleted."
	}
	p.render(w, r, http.StatusOK, data)
}

func (p *Portal) adminOrganization(w http.ResponseWriter, r *http.Request, account store.Account) {
	p.renderAdminOrganization(w, r, account, http.StatusOK, "")
}

func (p *Portal) renderAdminOrganization(w http.ResponseWriter, r *http.Request, account store.Account, status int, issue string) {
	id := r.PathValue("org")
	if !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	org, err := p.store.AdminOrganization(r.Context(), id)
	if errors.Is(err, store.ErrOrganization) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	data := page{Title: org.Name, View: "admin-organization", Session: account.Username, AdminOrganization: &org, Error: issue}
	if r.URL.Query().Get("saved") == "renamed" {
		data.Message = "Organization renamed."
	}
	p.render(w, r, status, data)
}

func (p *Portal) changeAdminOrganization(w http.ResponseWriter, r *http.Request, account store.Account) {
	id, action := r.PathValue("org"), r.PathValue("action")
	if !vaultID.MatchString(id) || (action != "rename" && action != "delete") {
		http.NotFound(w, r)
		return
	}
	hash, ok := p.confirmCurrentPassword(w, r, account, func() {
		p.renderAdminOrganization(w, r, account, http.StatusForbidden, "Enter your current password to manage this organization.")
	})
	if !ok {
		return
	}

	var err error
	session := p.cookie(r, "session")
	destination := adminOrganizationsPath + "/" + id + "?saved=renamed"
	switch action {
	case "rename":
		name := strings.TrimSpace(r.PostForm.Get("name"))
		if !validLabel(name) {
			p.renderAdminOrganization(w, r, account, http.StatusBadRequest, "Enter an organization name of up to 64 characters.")
			return
		}
		err = p.store.RenameOrganization(r.Context(), account.ID, session, hash, id, name)
	case "delete":
		name := r.PostForm.Get("confirm_name")
		members, memberErr := strconv.Atoi(r.PostForm.Get("members"))
		vaults, vaultErr := strconv.Atoi(r.PostForm.Get("vaults"))
		if name == "" || memberErr != nil || vaultErr != nil || members < 0 || vaults < 0 {
			p.renderAdminOrganization(w, r, account, http.StatusBadRequest, "Type the organization name to confirm deletion.")
			return
		}
		err = p.store.DeleteOrganization(r.Context(), account.ID, session, hash, id, name, members, vaults)
		destination = adminOrganizationsPath + "?saved=deleted"
	}
	switch {
	case err == nil:
		redirect(w, r, destination)
	case errors.Is(err, store.ErrOrganization):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrSession):
		redirect(w, r, "/sign-in")
	case errors.Is(err, store.ErrServerAdmin):
		http.Error(w, "Server administrator access required.", http.StatusForbidden)
	case errors.Is(err, store.ErrOrganizationName):
		p.renderAdminOrganization(w, r, account, http.StatusConflict, "An organization already uses that name.")
	case errors.Is(err, store.ErrOrganizationChanged):
		p.renderAdminOrganization(w, r, account, http.StatusConflict, "The organization name or counts did not match. Review the current details and try again.")
	default:
		fail(w, err)
	}
}
