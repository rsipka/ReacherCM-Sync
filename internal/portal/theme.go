package portal

import (
	"errors"
	"net/http"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func (p *Portal) changeTheme(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	theme := r.PostForm.Get("theme")
	switch theme {
	case "system", "dark", "light":
	default:
		data := accountSettingsPage(account, "appearance")
		data.Error = "Choose System, Dark, or Light."
		p.render(w, r, http.StatusBadRequest, data)
		return
	}
	if err := p.store.UpdatePortalTheme(r.Context(), account.ID, theme); err != nil {
		if errors.Is(err, store.ErrAccount) {
			redirect(w, r, "/sign-in")
			return
		}
		fail(w, err)
		return
	}
	redirect(w, r, accountAppearancePath+"?saved=theme")
}
