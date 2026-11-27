package portal

import (
	"net/http"
	"slices"
	"strconv"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func validTheme(theme string) bool {
	return slices.Contains(portablePreferences["theme"], theme)
}

func (p *Portal) changeTheme(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	data := page{Title: "Account", View: "account", Session: account.Username, Email: account.Email}
	theme := r.PostForm.Get("theme")
	revision, err := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	if err != nil || revision < 0 || !validTheme(theme) {
		data.Error = "Choose System, Light, or Dark."
		p.render(w, r, http.StatusBadRequest, data)
		return
	}
	_, conflict, err := p.store.PatchPreferences(r.Context(), store.PreferenceOwner{AccountID: account.ID},
		revision, map[string]*string{"theme": &theme})
	if err != nil {
		fail(w, err)
		return
	}
	if conflict {
		data.Error = "Account preferences changed while this page was open. Review the theme selection and save again."
		p.render(w, r, http.StatusConflict, data)
		return
	}
	redirect(w, r, "/account?saved=theme")
}
