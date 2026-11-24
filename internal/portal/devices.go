package portal

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func validLabel(label string) bool {
	return label != "" && utf8.ValidString(label) && utf8.RuneCountInString(label) <= 64 &&
		strings.IndexFunc(label, unicode.IsControl) < 0
}

func jsonResponse(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func (p *Portal) devices(w http.ResponseWriter, r *http.Request, account store.Account) {
	p.renderDevices(w, r, account, http.StatusOK, "")
}

func (p *Portal) renderDevices(w http.ResponseWriter, r *http.Request, account store.Account, status int, message string) {
	devices, err := p.store.Devices(r.Context(), account.ID)
	if err != nil {
		fail(w, err)
		return
	}
	data := page{Title: "Devices", View: "devices", Session: account.Username, Devices: devices, Error: message}
	switch r.URL.Query().Get("from") {
	case "rename":
		data.Message = "Device renamed."
	case "remove":
		data.Message = "Device removed."
	}
	p.render(w, r, status, data)
}

func (p *Portal) addDevice(w http.ResponseWriter, r *http.Request, account store.Account) {
	p.render(w, r, http.StatusOK, page{Title: "Add device", View: "add-device", Session: account.Username})
}

func (p *Portal) confirmRemove(w http.ResponseWriter, r *http.Request, account store.Account) {
	device, err := p.store.FindDevice(r.Context(), account.ID, r.PathValue("id"))
	if errors.Is(err, store.ErrDevice) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	p.render(w, r, http.StatusOK, page{
		Title: "Remove device", View: "remove-device", Session: account.Username,
		DeviceID: device.ID, DeviceLabel: device.Label,
	})
}

func (p *Portal) renameDevice(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	label := strings.TrimSpace(r.PostForm.Get("label"))
	if !validLabel(label) {
		p.renderDevices(w, r, account, http.StatusBadRequest, "Enter a device name of up to 64 characters.")
		return
	}
	err := p.store.RenameDevice(r.Context(), account.ID, r.PathValue("id"), label)
	if errors.Is(err, store.ErrDevice) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	redirect(w, r, "/devices?from=rename")
}

func (p *Portal) removeDevice(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	err := p.store.RevokeDevice(r.Context(), account.ID, r.PathValue("id"))
	if errors.Is(err, store.ErrDevice) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	redirect(w, r, "/devices?from=remove")
}

func (p *Portal) browserAPI(handler func(http.ResponseWriter, *http.Request, store.Account)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		account, err := p.currentAccount(r)
		if errors.Is(err, store.ErrAccount) {
			jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "sign_in_required"})
			return
		}
		if err != nil {
			fail(w, err)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead &&
			!p.validCSRF(r, r.Header.Get("X-CSRF-Token")) {
			jsonResponse(w, http.StatusForbidden, map[string]string{"error": "invalid_csrf"})
			return
		}
		handler(w, r, account)
	}
}

func (p *Portal) listDeviceAPI(w http.ResponseWriter, r *http.Request, account store.Account) {
	devices, err := p.store.Devices(r.Context(), account.ID)
	if err != nil {
		fail(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, devices)
}

func (p *Portal) changeDeviceAPI(w http.ResponseWriter, r *http.Request, account store.Account) {
	var err error
	id := r.PathValue("id")
	if r.Method == http.MethodDelete {
		err = p.store.RevokeDevice(r.Context(), account.ID, id)
	} else {
		var input struct {
			Label string `json:"label"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || !validLabel(strings.TrimSpace(input.Label)) {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_label"})
			return
		}
		err = p.store.RenameDevice(r.Context(), account.ID, id, strings.TrimSpace(input.Label))
	}
	if errors.Is(err, store.ErrDevice) {
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "device_not_found"})
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func deviceTime(value time.Time) string {
	return value.UTC().Format("02 Jan 2006, 15:04 UTC")
}
