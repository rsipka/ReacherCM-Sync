package portal

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const DefaultVaultMaxBytes = 16 << 20
const MaxVaultBytes = 64 << 20

var vaultID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var vaultETag = regexp.MustCompile(`^"[0-9a-f]{64}"$`)

func deviceBearer(r *http.Request) string {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || !store.ValidToken(token) {
		return ""
	}
	return token
}

func vaultUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer`)
	jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "device_sign_in_required"})
}

func (p *Portal) vaults(w http.ResponseWriter, r *http.Request) {
	token := deviceBearer(r)
	if token == "" {
		vaultUnauthorized(w)
		return
	}
	ids, err := p.store.VaultIDs(r.Context(), token)
	if errors.Is(err, store.ErrDeviceToken) {
		vaultUnauthorized(w)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, map[string][]string{"vault_ids": ids})
}

// Authenticated bundle transfers have a bounded allowance for slow links.
func bundleDeadline(w http.ResponseWriter, upload bool, size int64) {
	const maxDuration = 5 * time.Minute
	duration := maxDuration
	if size >= 0 {
		duration = 15*time.Second + time.Duration(min(size, int64(MaxVaultBytes)+maxRotationMetadata+4)/(128<<10))*time.Second
	}
	deadline := time.Now().Add(min(duration, maxDuration))
	controller := http.NewResponseController(w)
	if upload {
		_ = controller.SetReadDeadline(deadline)
	}
	_ = controller.SetWriteDeadline(deadline)
}

func (p *Portal) bundleSlot(w http.ResponseWriter) bool {
	select {
	case p.bundleSlots <- struct{}{}:
		return true
	default:
		w.Header().Set("Retry-After", "1")
		jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "vault_service_busy"})
		return false
	}
}

func (p *Portal) getVaultBundle(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	id, org := r.PathValue("id"), r.PathValue("org")
	if !p.bundleSlot(w) {
		return
	}
	defer func() { <-p.bundleSlots }()
	var cached []string
	for _, line := range r.Header.Values("If-None-Match") {
		for item := range strings.SplitSeq(line, ",") {
			tag := strings.TrimSpace(item)
			if tag == "*" {
				cached = []string{"*"}
				break
			}
			if tag = strings.TrimPrefix(tag, "W/"); vaultETag.MatchString(tag) {
				cached = append(cached, tag)
			}
		}
	}
	var bundle store.VaultBundle
	var err error
	if org == "" {
		bundle, err = p.store.ReadVaultBundle(r.Context(), token, id, cached)
	} else {
		bundle, err = p.store.ReadSharedVault(r.Context(), token, org, id, cached)
	}
	switch {
	case errors.Is(err, store.ErrDeviceToken):
		vaultUnauthorized(w)
		return
	case errors.Is(err, store.ErrVaultBundleMissing):
		// Marked, so that clients tell a vault with no bundle from a 404
		// of a reverse proxy or of another service at the same address,
		// which must not make them write the whole vault again.
		w.Header().Set("X-Reacher-Vault-Missing", "1")
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "vault_bundle_missing"})
		return
	case errors.Is(err, store.ErrOrganization):
		http.NotFound(w, r)
		return
	case err != nil:
		fail(w, err)
		return
	}
	if bundle.WasRestored && r.Header.Get("X-Reacher-Vault-History") != "1" {
		jsonResponse(w, http.StatusUpgradeRequired, map[string]string{"error": "vault_restore_update_required"})
		return
	}
	w.Header().Set("ETag", bundle.ETag)
	if bundle.Bytes == nil {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	bundleDeadline(w, false, int64(len(bundle.Bytes)))
	_, _ = w.Write(bundle.Bytes)
}

func (p *Portal) putVaultBundle(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	id, org := r.PathValue("id"), r.PathValue("org")
	match, none := r.Header.Values("If-Match"), r.Header.Values("If-None-Match")
	var expected string
	switch {
	case len(match) == 0 && len(none) == 0:
		jsonResponse(w, http.StatusPreconditionRequired, map[string]string{"error": "vault_revision_required"})
		return
	case len(match) == 1 && len(none) == 0 && vaultETag.MatchString(match[0]):
		expected = match[0]
	case len(match) == 0 && len(none) == 1 && none[0] == "*":
		// Creation.
	default:
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vault_precondition"})
		return
	}
	// Check access before accepting a potentially large body. The write checks
	// it again in the same transaction that updates the bundle.
	var err error
	if org == "" {
		_, _, err = p.store.DeviceAccount(r.Context(), token)
	} else {
		err = p.store.CanWriteSharedVault(r.Context(), token, org, id, expected == "")
	}
	if err != nil {
		sharedVaultError(w, err)
		return
	}
	if !p.bundleSlot(w) {
		return
	}
	defer func() { <-p.bundleSlots }()
	bundleDeadline(w, true, r.ContentLength)
	r.Body = http.MaxBytesReader(w, r.Body, p.vaultMaxBytes)
	data, err := io.ReadAll(r.Body)
	var oversized *http.MaxBytesError
	switch {
	case errors.As(err, &oversized):
		jsonResponse(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "vault_bundle_too_large"})
		return
	case err != nil || len(data) == 0:
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vault_bundle"})
		return
	}
	etag := bundleETag(data)
	bundle := store.VaultBundle{ETag: etag, Bytes: data, DisplayName: vaultDisplayName(data, id)}
	if org == "" {
		err = p.store.WriteVaultBundle(r.Context(), token, id, expected, bundle, r.Header.Get("X-Reacher-Vault-History") == "1")
	} else {
		var epoch int64
		if value := r.Header.Get("X-Reacher-Vault-Key-Epoch"); value != "" {
			epoch, err = strconv.ParseInt(value, 10, 64)
			if err != nil || epoch < 0 {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vault_key_epoch"})
				return
			}
		}
		err = p.store.WriteSharedVault(r.Context(), token, org, id, expected, bundle, epoch, r.Header.Get("X-Reacher-Vault-History") == "1")
	}
	switch {
	case errors.Is(err, store.ErrDeviceToken):
		vaultUnauthorized(w)
	case errors.Is(err, store.ErrVaultAlreadyExists):
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "personal_vault_exists"})
	case errors.Is(err, store.ErrVaultRestoreUpgrade):
		jsonResponse(w, http.StatusUpgradeRequired, map[string]string{"error": "vault_restore_update_required"})
	case errors.Is(err, store.ErrVaultRevision):
		jsonResponse(w, http.StatusPreconditionFailed, map[string]string{"error": "vault_revision_changed"})
	case err != nil:
		sharedVaultError(w, err)
	default:
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNoContent)
	}
}

func bundleETag(data []byte) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}
