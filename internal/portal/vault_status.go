package portal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func bundleSize(locale string, size int64) string {
	switch {
	case size >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(size)/(1<<20))
	case size >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(size)/(1<<10))
	default:
		return translate(locale, "{0} bytes", size)
	}
}

// Format 1 carries the vault name in a cleartext header. Read a bounded
// prefix only. Opaque bundles and unsupported headers can still be stored.
func vaultDisplayName(data []byte, id string) string {
	const maxHeaderPrefix = 16 << 10
	in := json.NewDecoder(bytes.NewReader(data[:min(len(data), maxHeaderPrefix)]))
	if start, err := in.Token(); err != nil || start != json.Delim('{') {
		return ""
	}
	key, err := in.Token()
	var version int
	if err != nil || key != "format" || in.Decode(&version) != nil || version != 1 {
		return ""
	}
	key, err = in.Token()
	if err != nil || key != "header" {
		return ""
	}
	if start, err := in.Token(); err != nil || start != json.Delim('[') {
		return ""
	}
	var vaultID, name struct {
		Text string `json:"t"`
	}
	if in.Decode(&vaultID) != nil || vaultID.Text != id || in.Decode(&name) != nil {
		return ""
	}
	value := strings.TrimSpace(name.Text)
	if !validLabel(value) {
		return ""
	}
	return value
}

func (p *Portal) vaultStatusPage(w http.ResponseWriter, r *http.Request, account store.Account) {
	vaults, err := p.store.VaultStatuses(r.Context(), account.ID)
	if err != nil {
		fail(w, err)
		return
	}
	p.render(w, r, http.StatusOK, page{
		Title: "Vaults", View: "vault-status", Session: account.Username, VaultStatuses: vaults,
	})
}

func (p *Portal) vaultDevicesPage(w http.ResponseWriter, r *http.Request, account store.Account) {
	org, id := r.PathValue("org"), r.PathValue("id")
	if !vaultID.MatchString(id) || (org != "" && !vaultID.MatchString(org)) {
		http.NotFound(w, r)
		return
	}
	vault, devices, members, err := p.store.VaultDeviceStatuses(r.Context(), account.ID, org, id)
	if errors.Is(err, store.ErrVaultBundleMissing) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	data := page{
		Title: "Vault details", View: "vault-devices", Session: account.Username,
		VaultStatus: vault, VaultDevices: devices, VaultMembers: members,
	}
	switch r.URL.Query().Get("saved") {
	case "label":
		data.Message = "Vault label saved."
	case "access":
		data.Message = "Access revoked. Complete key rotation from Reacher CM."
	}
	p.render(w, r, http.StatusOK, data)
}

func (p *Portal) reportVaultApplied(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	match := r.Header.Values("If-Match")
	if len(match) == 0 {
		jsonResponse(w, http.StatusPreconditionRequired, map[string]string{"error": "vault_revision_required"})
		return
	}
	if len(match) != 1 || !vaultETag.MatchString(match[0]) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vault_precondition"})
		return
	}
	err := p.store.ReportVaultApplied(r.Context(), token, r.PathValue("org"), r.PathValue("id"), match[0])
	switch {
	case errors.Is(err, store.ErrVaultRevision):
		jsonResponse(w, http.StatusPreconditionFailed, map[string]string{"error": "vault_revision_changed"})
	case errors.Is(err, store.ErrVaultBundleMissing):
		http.NotFound(w, r)
	case err != nil:
		sharedVaultError(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
