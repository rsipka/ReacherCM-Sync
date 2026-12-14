package portal

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func redirectLegacyOrganization(w http.ResponseWriter, r *http.Request, _ store.Account) {
	destination := organizationsPath
	if id := r.PathValue("org"); id != "" {
		if !vaultID.MatchString(id) {
			http.NotFound(w, r)
			return
		}
		destination += "/" + id
	}
	if r.URL.RawQuery != "" {
		destination += "?" + r.URL.RawQuery
	}
	redirect(w, r, destination)
}

func (p *Portal) changeAdminOrganization(w http.ResponseWriter, r *http.Request, account store.Account) {
	id, action := r.PathValue("org"), r.PathValue("action")
	if !vaultID.MatchString(id) || (action != "rename" && action != "delete") {
		http.NotFound(w, r)
		return
	}
	hash, ok := p.confirmCurrentPassword(w, r, account, func() {
		p.renderOrganization(w, r, account, http.StatusForbidden, page{OrgSection: "admin", Error: "Enter your current password to manage this organization."})
	})
	if !ok {
		return
	}

	var err error
	session := p.cookie(r, "session")
	destination := organizationsPath + "/" + id + "/admin?saved=renamed"
	switch action {
	case "rename":
		name := strings.TrimSpace(r.PostForm.Get("name"))
		if !validLabel(name) {
			p.renderOrganization(w, r, account, http.StatusBadRequest, page{OrgSection: "admin", Error: "Enter an organization name of up to 64 characters."})
			return
		}
		err = p.store.RenameOrganization(r.Context(), account.ID, session, hash, id, name)
	case "delete":
		name := r.PostForm.Get("confirm_name")
		members, memberErr := strconv.Atoi(r.PostForm.Get("members"))
		vaults, vaultErr := strconv.Atoi(r.PostForm.Get("vaults"))
		if name == "" || memberErr != nil || vaultErr != nil || members < 0 || vaults < 0 {
			p.renderOrganization(w, r, account, http.StatusBadRequest, page{OrgSection: "admin", Error: "Type the organization name to confirm deletion."})
			return
		}
		err = p.store.DeleteOrganization(r.Context(), account.ID, session, hash, id, name, members, vaults)
		destination = organizationsPath + "?saved=deleted"
	}
	switch {
	case err == nil:
		redirect(w, r, destination)
	case errors.Is(err, store.ErrOrganization):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrSession):
		redirect(w, r, "/sign-in")
	case errors.Is(err, store.ErrServerAdmin):
		localizedError(w, r, "Server administrator access required.", http.StatusForbidden)
	case errors.Is(err, store.ErrOrganizationName):
		p.renderOrganization(w, r, account, http.StatusConflict, page{OrgSection: "admin", Error: "An organization already uses that name."})
	case errors.Is(err, store.ErrOrganizationChanged):
		p.renderOrganization(w, r, account, http.StatusConflict, page{OrgSection: "admin", Error: "The organization name or counts did not match. Review the current details and try again."})
	default:
		fail(w, err)
	}
}
