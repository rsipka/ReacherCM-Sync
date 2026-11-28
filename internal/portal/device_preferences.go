package portal

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func validateDevicePreferenceReport(report *store.DevicePreferenceReport) bool {
	// A newer client can know settings that are absent from this server's catalog.
	for key, mode := range report.Modes {
		definition, known := preferenceCatalog[key]
		if !known {
			delete(report.Modes, key)
			continue
		}
		switch mode {
		case "unavailable":
		case "device_only":
			if definition.Kind != "local" {
				return false
			}
		case "sync", "keep_local":
			if definition.Kind == "local" {
				return false
			}
		default:
			return false
		}
	}
	if len(report.Modes) == 0 || (!report.ShareLocalValues && len(report.LocalValues) != 0) {
		return false
	}
	for key, value := range report.LocalValues {
		definition, known := preferenceCatalog[key]
		if !known {
			delete(report.LocalValues, key)
			continue
		}
		mode := report.Modes[key]
		if !definition.ReportValue || !(mode == "device_only" || mode == "keep_local" || (mode == "sync" && !report.SyncEnabled)) {
			return false
		}
		if definition.Kind == "local" {
			definition.Kind = definition.DeviceValueKind
		}
		if !definition.accepts(value) {
			return false
		}
	}
	return true
}

func (p *Portal) reportDevicePreferences(w http.ResponseWriter, r *http.Request) {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || !store.ValidToken(token) {
		preferenceUnauthorized(w, true)
		return
	}
	var report store.DevicePreferenceReport
	r.Body = http.MaxBytesReader(w, r.Body, 24<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&report) != nil || decoder.Decode(new(any)) != io.EOF || !validateDevicePreferenceReport(&report) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_preference_report"})
		return
	}
	err := p.store.ReportDevicePreferences(r.Context(), token, report)
	if errors.Is(err, store.ErrDeviceToken) {
		preferenceUnauthorized(w, true)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *Portal) viewDevicePreferences(w http.ResponseWriter, r *http.Request, account store.Account) {
	device, err := p.store.DevicePreferences(r.Context(), account.ID, r.PathValue("id"))
	if errors.Is(err, store.ErrDevice) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	data := page{
		Title: "Device preferences", View: "device-preferences", Session: account.Username,
		DevicePreferences: device,
	}
	if device.Report != nil {
		data.PreferenceGroups = preferenceGroups(nil, device.Report, preferenceEditorState{})
	}
	p.render(w, r, http.StatusOK, data)
}
