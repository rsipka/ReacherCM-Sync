package portal

import (
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func (p *Portal) vaultDeviceLinks(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		links, err := p.store.VaultDeviceLinks(r.Context(), token)
		if err != nil {
			vaultDeviceLinkError(w, err)
			return
		}
		jsonResponse(w, http.StatusOK, links)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	if r.ParseForm() != nil {
		http.Error(w, "Invalid link request", http.StatusBadRequest)
		return
	}
	id, action, value := r.PostForm.Get("id"), r.PathValue("action"), r.PostForm.Get("value")
	valid := (action == "start" && id == "" && store.ValidToken(value)) ||
		(store.ValidToken(id) && validVaultLinkAction(action, value))
	if !valid {
		http.Error(w, "Invalid link request", http.StatusBadRequest)
		return
	}
	link, err := p.store.ChangeVaultDeviceLink(r.Context(), token, action, id, value)
	if err != nil {
		vaultDeviceLinkError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, link)
}

func validVaultLinkAction(action, value string) bool {
	switch action {
	case "claim", "reveal":
		return store.ValidToken(value)
	case "status", "cancel":
		return value == ""
	case "deliver":
		decoded, err := base64.RawURLEncoding.DecodeString(value)
		return err == nil && len(decoded) >= 40 && len(decoded) <= 64<<10
	default:
		return false
	}
}

func vaultDeviceLinkError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrDeviceToken) {
		vaultUnauthorized(w)
		return
	}
	for reason, cause := range map[string]error{
		"own_request":     store.ErrVaultLinkOwnRequest,
		"other_account":   store.ErrVaultLinkOtherAccount,
		"already_claimed": store.ErrVaultLinkClaimed,
	} {
		if errors.Is(err, cause) {
			jsonResponse(w, http.StatusConflict, map[string]string{"error": reason})
			return
		}
	}
	pairingError(w, err)
}
