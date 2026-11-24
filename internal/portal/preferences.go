package portal

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

var portablePreferences = map[string][]string{
	"theme":               {"dark", "light", "system"},
	"locale":              {"en", "cs", "de", "es", "fr", "el", "it", "bg", "ru", "zh"},
	"terminalCursorStyle": {"block", "underline", "bar"},
}

func validPreferenceChanges(edits map[string]*string) bool {
	if len(edits) == 0 {
		return false
	}
	for key, value := range edits {
		allowed, ok := portablePreferences[key]
		if !ok {
			return false
		}
		if value != nil {
			var valid bool
			for _, choice := range allowed {
				valid = valid || choice == *value
			}
			if !valid {
				return false
			}
		}
	}
	return true
}

func preferenceUnauthorized(w http.ResponseWriter, bearer bool) {
	if bearer {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	}
	jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "sign_in_required"})
}

func (p *Portal) preferenceEndpoint(w http.ResponseWriter, r *http.Request) {
	var owner store.PreferenceOwner
	bearer := r.Header.Get("Authorization") != ""
	if header := r.Header.Get("Authorization"); bearer {
		scheme, token, found := strings.Cut(header, " ")
		if !found || !strings.EqualFold(scheme, "Bearer") || !store.ValidToken(token) {
			preferenceUnauthorized(w, true)
			return
		}
		owner.DeviceToken = token
	} else {
		account, err := p.currentAccount(r)
		if errors.Is(err, store.ErrAccount) {
			preferenceUnauthorized(w, false)
			return
		}
		if err != nil {
			fail(w, err)
			return
		}
		if r.Method == http.MethodPatch && !p.validCSRF(r, r.Header.Get("X-CSRF-Token")) {
			jsonResponse(w, http.StatusForbidden, map[string]string{"error": "invalid_csrf"})
			return
		}
		owner.AccountID = account.ID
	}

	var prefs store.Preferences
	var err error
	status := http.StatusOK
	if r.Method == http.MethodPatch {
		var input struct {
			Revision *int64             `json:"revision"`
			Changes  map[string]*string `json:"changes"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF ||
			input.Revision == nil || *input.Revision < 0 || !validPreferenceChanges(input.Changes) {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_preferences"})
			return
		}
		var conflict bool
		prefs, conflict, err = p.store.PatchPreferences(r.Context(), owner, *input.Revision, input.Changes)
		if conflict {
			status = http.StatusConflict
		}
	} else {
		prefs, err = p.store.Preferences(r.Context(), owner)
	}
	if errors.Is(err, store.ErrDeviceToken) {
		preferenceUnauthorized(w, bearer)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	jsonResponse(w, status, prefs)
}
