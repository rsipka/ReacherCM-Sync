package portal

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const maxRotationMetadata = 1 << 20

func (p *Portal) getVaultRotation(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	state, err := p.store.SharedVaultRotation(r.Context(), token, r.PathValue("org"), r.PathValue("id"))
	if err != nil {
		sharedVaultError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, state)
}

func (p *Portal) putVaultRotation(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	org, id := r.PathValue("org"), r.PathValue("id")
	match := r.Header.Values("If-Match")
	if len(match) != 1 || !vaultETag.MatchString(match[0]) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vault_precondition"})
		return
	}
	state, err := p.store.SharedVaultRotation(r.Context(), token, org, id)
	if err != nil {
		sharedVaultError(w, err)
		return
	}
	if state.Revision != match[0] {
		jsonResponse(w, http.StatusPreconditionFailed, map[string]string{"error": "vault_revision_changed"})
		return
	}
	if !p.bundleSlot(w) {
		return
	}
	defer func() { <-p.bundleSlots }()
	bundleDeadline(w, true, r.ContentLength)
	r.Body = http.MaxBytesReader(w, r.Body, p.vaultMaxBytes+maxRotationMetadata+4)
	var size uint32
	if binary.Read(r.Body, binary.BigEndian, &size) != nil || size == 0 || size > maxRotationMetadata {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vault_rotation"})
		return
	}
	metadata := make([]byte, size)
	var rotation store.VaultRotation
	if _, err := io.ReadFull(r.Body, metadata); err != nil || json.Unmarshal(metadata, &rotation) != nil || !validRotation(rotation) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vault_rotation"})
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, p.vaultMaxBytes+1))
	if int64(len(data)) > p.vaultMaxBytes {
		jsonResponse(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "vault_bundle_too_large"})
		return
	}
	if err != nil || len(data) == 0 {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vault_bundle"})
		return
	}
	sum := sha256.Sum256(data)
	bundle := store.VaultBundle{ETag: `"` + hex.EncodeToString(sum[:]) + `"`, Bytes: data, DisplayName: vaultDisplayName(data, id)}
	err = p.store.RotateSharedVault(r.Context(), token, org, id, match[0], rotation, bundle)
	switch {
	case errors.Is(err, store.ErrVaultRevision):
		jsonResponse(w, http.StatusPreconditionFailed, map[string]string{"error": "vault_revision_changed"})
	case err != nil:
		sharedVaultError(w, err)
	default:
		w.Header().Set("ETag", bundle.ETag)
		w.WriteHeader(http.StatusNoContent)
	}
}

func validRotation(rotation store.VaultRotation) bool {
	if (rotation.Revoke != "") == rotation.Complete ||
		(rotation.Revoke != "" && !usernamePattern.MatchString(rotation.Revoke)) ||
		rotation.KeyEpoch < 0 || rotation.ACLVersion < 0 || !validWrappedKey(rotation.OwnerKey) {
		return false
	}
	for username, grant := range rotation.Grants {
		if !usernamePattern.MatchString(username) ||
			!validRecipientProof(grant.RecipientProof) || !validWrappedKey(grant.WrappedKey) {
			return false
		}
	}
	return true
}
