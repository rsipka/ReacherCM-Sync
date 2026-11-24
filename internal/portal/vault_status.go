package portal

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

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
		Title: "Vault sync", View: "vault-status", Session: account.Username, VaultStatuses: vaults,
	})
}
