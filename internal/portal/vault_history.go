package portal

import (
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const vaultRestoreRequestHeader = "X-Reacher-Vault-Restore-Request"
const vaultRestoreActiveHeader = "X-Reacher-Vault-Active-Revision"

func personalHistoryPath(id string) string {
	return "/vaults/" + id + "/history"
}

func vaultHistoryPath(org, id string) string {
	if org == "" {
		return personalHistoryPath(id)
	}
	return "/vaults/organizations/" + org + "/" + id + "/history"
}

func validVaultScope(org, id string) bool {
	return vaultID.MatchString(id) && (org == "" || vaultID.MatchString(org))
}

func (p *Portal) vaultHistoryPage(w http.ResponseWriter, r *http.Request, account store.Account) {
	org, id := r.PathValue("org"), r.PathValue("id")
	if !validVaultScope(org, id) {
		http.NotFound(w, r)
		return
	}
	var history store.VaultHistory
	var err error
	if org == "" {
		history, err = p.store.PersonalVaultHistory(r.Context(), account.ID, id)
	} else {
		history, err = p.store.SharedVaultHistory(r.Context(), account.ID, org, id)
	}
	if errors.Is(err, store.ErrVaultBundleMissing) || errors.Is(err, store.ErrOrganization) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	data := page{Title: "Vault history", View: "vault-history", Session: account.Username, VaultStatus: store.VaultStatus{ID: id, OrganizationID: org},
		VaultHistory: history}
	if selected := r.PathValue("snapshot"); selected != "" {
		for i := range history.Snapshots {
			snapshot := &history.Snapshots[i]
			if snapshot.CanRestore && strconv.FormatInt(snapshot.ID, 10) == selected {
				data.RestoreSnapshot = snapshot
				data.Title = "Confirm vault restore"
				break
			}
		}
		if data.RestoreSnapshot == nil {
			http.NotFound(w, r)
			return
		}
	}
	switch r.URL.Query().Get("saved") {
	case "requested":
		data.Message = "Restore requested."
	case "cancelled":
		data.Message = "Restore request cancelled."
	case "changed":
		data.Error = "The active vault or restore request changed. Review the history and try again."
	}
	p.render(w, r, http.StatusOK, data)
}

func (p *Portal) requestVaultRestore(w http.ResponseWriter, r *http.Request, account store.Account) {
	org, id := r.PathValue("org"), r.PathValue("id")
	snapshot, err := strconv.ParseInt(r.PathValue("snapshot"), 10, 64)
	if !validVaultScope(org, id) || err != nil || snapshot <= 0 {
		http.NotFound(w, r)
		return
	}
	if !p.parseForm(w, r) {
		return
	}
	expected := r.PostForm.Get("revision")
	if !vaultETag.MatchString(expected) {
		localizedError(w, r, "The displayed revision is invalid.", http.StatusBadRequest)
		return
	}
	if org == "" {
		err = p.store.RequestPersonalVaultRestore(r.Context(), account.ID, id, snapshot, expected)
	} else {
		acl, parseErr := strconv.ParseInt(r.PostForm.Get("acl_version"), 10, 64)
		if parseErr != nil || acl < 0 {
			localizedError(w, r, "The displayed access revision is invalid.", http.StatusBadRequest)
			return
		}
		err = p.store.RequestSharedVaultRestore(r.Context(), account.ID, org, id, snapshot, expected, acl)
	}
	p.finishVaultHistoryAction(w, r, vaultHistoryPath(org, id), "requested", err)
}

func (p *Portal) cancelVaultRestore(w http.ResponseWriter, r *http.Request, account store.Account) {
	org, id := r.PathValue("org"), r.PathValue("id")
	if !validVaultScope(org, id) {
		http.NotFound(w, r)
		return
	}
	if !p.parseForm(w, r) {
		return
	}
	request := r.PostForm.Get("restore_request")
	if !store.ValidToken(request) {
		localizedError(w, r, "The restore request is invalid.", http.StatusBadRequest)
		return
	}
	var err error
	if org == "" {
		err = p.store.CancelPersonalVaultRestore(r.Context(), account.ID, id, request)
	} else {
		err = p.store.CancelSharedVaultRestore(r.Context(), account.ID, org, id, request)
	}
	p.finishVaultHistoryAction(w, r, vaultHistoryPath(org, id), "cancelled", err)
}

func (p *Portal) finishVaultHistoryAction(w http.ResponseWriter, r *http.Request, path, saved string, err error) {
	switch {
	case err == nil:
		redirect(w, r, path+"?saved="+saved)
	case errors.Is(err, store.ErrVaultBundleMissing), errors.Is(err, store.ErrOrganization):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrVaultRevision), errors.Is(err, store.ErrVaultRestorePending), errors.Is(err, store.ErrVaultSnapshotMissing), errors.Is(err, store.ErrVaultSnapshotKey):
		redirect(w, r, path+"?saved=changed")
	default:
		fail(w, err)
	}
}

func (p *Portal) getPendingVaultRestore(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok || !p.bundleSlot(w) {
		return
	}
	defer func() { <-p.bundleSlots }()
	var restore store.VaultRestore
	var err error
	org, id := r.PathValue("org"), r.PathValue("id")
	if org == "" {
		restore, err = p.store.PendingVaultRestore(r.Context(), token, id, r.Method != http.MethodHead)
	} else {
		restore, err = p.store.PendingSharedVaultRestore(r.Context(), token, org, id, r.Method != http.MethodHead)
	}
	switch {
	case errors.Is(err, store.ErrVaultSnapshotMissing):
		http.NotFound(w, r)
	case err != nil:
		sharedVaultError(w, err)
	default:
		w.Header().Set(vaultRestoreRequestHeader, restore.RequestID)
		w.Header().Set(vaultRestoreActiveHeader, restore.Current)
		w.Header().Set("ETag", restore.Snapshot.ETag)
		w.Header().Set("Content-Type", "application/octet-stream")
		if r.Method != http.MethodHead {
			bundleDeadline(w, false, int64(len(restore.Snapshot.Bytes)))
			_, _ = w.Write(restore.Snapshot.Bytes)
		}
	}
}

func (p *Portal) putPendingVaultRestore(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	org, id := r.PathValue("org"), r.PathValue("id")
	expected, request := r.Header.Get("If-Match"), r.Header.Get(vaultRestoreRequestHeader)
	if !vaultETag.MatchString(expected) || !store.ValidToken(request) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vault_restore_precondition"})
		return
	}
	if _, _, err := p.store.DeviceAccount(r.Context(), token); err != nil {
		sharedVaultError(w, err)
		return
	}
	if !p.bundleSlot(w) {
		return
	}
	defer func() { <-p.bundleSlots }()
	bundleDeadline(w, true, r.ContentLength)
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, p.vaultMaxBytes))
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
		err = p.store.CompletePersonalVaultRestore(r.Context(), token, id, request, expected, bundle)
	} else {
		err = p.store.CompleteSharedVaultRestore(r.Context(), token, org, id, request, expected, bundle)
	}
	switch {
	case errors.Is(err, store.ErrVaultBundleMissing):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrVaultRevision):
		jsonResponse(w, http.StatusPreconditionFailed, map[string]string{"error": "vault_revision_changed"})
	case err != nil:
		sharedVaultError(w, err)
	default:
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNoContent)
	}
}
