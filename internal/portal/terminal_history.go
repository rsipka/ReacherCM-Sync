package portal

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

const maxTerminalHistoryRequestBytes = 3 << 20

var terminalHistoryID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (p *Portal) getTerminalHistory(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	after := store.TerminalHistoryCursor{Anchor: query.Get("anchor")}
	var err error
	if query.Has("after") {
		after.Revision, err = strconv.ParseInt(query.Get("after"), 10, 64)
	}
	if err != nil || !after.Valid() {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_terminal_history_cursor"})
		return
	}
	if !p.bundleSlot(w) {
		return
	}
	defer func() { <-p.bundleSlots }()
	page, err := p.store.TerminalHistory(r.Context(), token, r.PathValue("id"), after)
	if terminalHistoryError(w, err, page.Cursor) {
		return
	}
	jsonResponse(w, http.StatusOK, page)
}

func (p *Portal) postTerminalHistory(w http.ResponseWriter, r *http.Request) {
	token, ok := deviceRouteToken(w, r)
	if !ok {
		return
	}
	if !p.bundleSlot(w) {
		return
	}
	defer func() { <-p.bundleSlots }()
	if _, _, err := p.store.DeviceAccount(r.Context(), token); terminalHistoryError(w, err, store.TerminalHistoryCursor{}) {
		return
	}

	var input struct {
		Cursor  *store.TerminalHistoryCursor  `json:"cursor"`
		Records []store.TerminalHistoryRecord `json:"records"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTerminalHistoryRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&input)
	if err == nil {
		if ending := decoder.Decode(new(any)); ending != io.EOF {
			err = ending
			if ending == nil {
				err = store.ErrTerminalHistoryRecord
			}
		}
	}
	var oversized *http.MaxBytesError
	if errors.As(err, &oversized) {
		jsonResponse(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "terminal_history_batch_too_large"})
		return
	}
	if err != nil || input.Cursor == nil || !input.Cursor.Valid() || !validTerminalHistoryRecords(input.Records) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_terminal_history_batch"})
		return
	}
	cursor, err := p.store.WriteTerminalHistory(r.Context(), token, r.PathValue("id"), *input.Cursor, input.Records)
	if terminalHistoryError(w, err, cursor) {
		return
	}
	jsonResponse(w, http.StatusOK, map[string]store.TerminalHistoryCursor{"cursor": cursor})
}

func validTerminalHistoryRecords(records []store.TerminalHistoryRecord) bool {
	if len(records) == 0 || len(records) > store.TerminalHistoryPageSize {
		return false
	}
	seen := make(map[string]bool, len(records))
	for _, record := range records {
		if seen[record.ID] || !terminalHistoryID.MatchString(record.ID) ||
			len(record.Ciphertext) == 0 || len(record.Ciphertext) > store.TerminalHistoryRecordBytes {
			return false
		}
		if record.Deleted {
			if record.RunID != "" {
				return false
			}
		} else if record.RunID == record.ID || !terminalHistoryID.MatchString(record.RunID) {
			return false
		}
		seen[record.ID] = true
	}
	return true
}

// terminalHistoryError reports whether it wrote an error response.
func terminalHistoryError(w http.ResponseWriter, err error, cursor store.TerminalHistoryCursor) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrDeviceToken):
		vaultUnauthorized(w)
	case errors.Is(err, store.ErrVaultBundleMissing):
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "personal_vault_not_found"})
	case errors.Is(err, store.ErrTerminalHistoryCursor):
		jsonResponse(w, http.StatusConflict, struct {
			Error  string                      `json:"error"`
			Cursor store.TerminalHistoryCursor `json:"cursor"`
		}{"terminal_history_cursor_changed", cursor})
	case errors.Is(err, store.ErrTerminalHistoryQuota):
		jsonResponse(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "terminal_history_storage_limit"})
	case errors.Is(err, store.ErrTerminalHistoryRecord):
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_terminal_history_batch"})
	default:
		fail(w, err)
	}
	return true
}
