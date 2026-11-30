package portal

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func sharedVaultError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrVaultStorageLimit):
		jsonResponse(w, http.StatusInsufficientStorage, map[string]string{"error": "account_vault_storage_limit"})
	case errors.Is(err, store.ErrDeviceToken):
		vaultUnauthorized(w)
	case errors.Is(err, store.ErrVaultRestorePending):
		jsonResponse(w, http.StatusLocked, map[string]string{"error": "vault_restore_pending"})
	case errors.Is(err, store.ErrOrganization):
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "organization_or_vault_not_found"})
	case errors.Is(err, store.ErrOrganizationRole):
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "insufficient_role"})
	case errors.Is(err, store.ErrOrganizationVaultOwner):
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "invalid_vault_owner_change"})
	case errors.Is(err, store.ErrVaultRotationRequired), errors.Is(err, store.ErrVaultRotationState):
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "vault_rotation_required_or_changed"})
	case errors.Is(err, store.ErrSharedVaultLimit):
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "organization_vault_limit"})
	default:
		fail(w, err)
	}
}

func deviceRouteToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	token := deviceBearer(r)
	if token == "" {
		vaultUnauthorized(w)
		return "", false
	}
	if id := r.PathValue("org"); id != "" && !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return "", false
	}
	if id := r.PathValue("id"); id != "" && !vaultID.MatchString(id) {
		http.NotFound(w, r)
		return "", false
	}
	return token, true
}

func (p *Portal) listDeviceOrganizations(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	orgs, err := p.store.DeviceOrganizations(r.Context(), token)
	if err != nil {
		sharedVaultError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, orgs)
}

func (p *Portal) listSharedVaults(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	vaults, err := p.store.SharedVaults(r.Context(), token, r.PathValue("org"))
	if err != nil {
		sharedVaultError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, vaults)
}

func (p *Portal) listSharedVaultGrants(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	grants, err := p.store.SharedVaultGrants(r.Context(), token, r.PathValue("org"), r.PathValue("id"))
	if err != nil {
		sharedVaultError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, grants)
}

func (p *Portal) sharedVaultGrant(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	username := Username(r.PathValue("username"))
	if !usernamePattern.MatchString(username) {
		http.NotFound(w, r)
		return
	}
	var grant struct {
		Role           string `json:"role"`
		WrappedKey     string `json:"wrapped_key"`
		RecipientProof string `json:"recipient_proof"`
		KeyEpoch       int64  `json:"key_epoch"`
	}
	if r.Method == http.MethodPut {
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&grant) != nil || decoder.Decode(new(any)) != io.EOF ||
			(grant.Role != "owner" && grant.Role != "editor" && grant.Role != "viewer") {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vault_grant"})
			return
		}
		if !validWrappedKey(grant.WrappedKey) || grant.KeyEpoch < 0 ||
			(grant.RecipientProof != "" && !validRecipientProof(grant.RecipientProof)) {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_wrapped_key"})
			return
		}
	}
	if err := p.store.ChangeSharedVaultGrant(r.Context(), token, r.PathValue("org"), r.PathValue("id"), username, grant.Role, grant.WrappedKey, grant.RecipientProof, grant.KeyEpoch); err != nil {
		sharedVaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validWrappedKey(value string) bool {
	if len(value) > 5464 {
		return false
	}
	wrapped, err := base64.StdEncoding.Strict().DecodeString(value)
	return err == nil && len(wrapped) >= 48 && len(wrapped) <= 4096
}

func validRecipientProof(value string) bool {
	if len(value) != 88 {
		return false
	}
	data, err := base64.StdEncoding.Strict().DecodeString(value)
	return err == nil && len(data) == 64
}
