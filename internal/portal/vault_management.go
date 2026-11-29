package portal

import (
	"errors"
	"net/http"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func (p *Portal) updateVaultLabel(w http.ResponseWriter, r *http.Request, account store.Account) {
	org, id := r.PathValue("org"), r.PathValue("id")
	if !vaultID.MatchString(id) || (org != "" && !vaultID.MatchString(org)) {
		http.NotFound(w, r)
		return
	}
	if !p.parseForm(w, r) {
		return
	}
	label := strings.TrimSpace(r.PostForm.Get("label"))
	if label != "" && !validLabel(label) {
		localizedError(w, r, "Enter a vault label of up to 64 characters.", http.StatusBadRequest)
		return
	}
	err := p.store.UpdateVaultLabel(r.Context(), account.ID, org, id, label)
	p.finishVaultChange(w, r, err, "label")
}

func (p *Portal) revokeVaultMember(w http.ResponseWriter, r *http.Request, account store.Account) {
	org, id := r.PathValue("org"), r.PathValue("id")
	if !vaultID.MatchString(org) || !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if !p.parseForm(w, r) {
		return
	}
	username := Username(r.PostForm.Get("username"))
	if !usernamePattern.MatchString(username) {
		localizedError(w, r, "Enter a valid username.", http.StatusBadRequest)
		return
	}
	err := p.store.RevokeVaultMember(r.Context(), account.ID, p.cookie(r, "session"), org, id, username, r.PostForm.Get("remove_copy") == "yes")
	p.finishVaultChange(w, r, err, "access")
}

func (p *Portal) finishVaultChange(w http.ResponseWriter, r *http.Request, err error, saved string) {
	switch {
	case errors.Is(err, store.ErrSession):
		redirect(w, r, "/sign-in")
	case errors.Is(err, store.ErrVaultBundleMissing), errors.Is(err, store.ErrOrganization):
		http.NotFound(w, r)
	case err != nil:
		fail(w, err)
	default:
		path := "/vaults/"
		if org := r.PathValue("org"); org != "" {
			path += "organizations/" + org + "/"
		}
		redirect(w, r, path+r.PathValue("id")+"/devices?saved="+saved)
	}
}
