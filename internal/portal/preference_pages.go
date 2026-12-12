package portal

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

// English display text for the labels in the shared preference catalog.
//
//go:embed preference-labels.en.json
var preferenceLabelsJSON []byte

var preferenceLabels = func() map[string]string {
	var labels map[string]string
	if err := json.Unmarshal(preferenceLabelsJSON, &labels); err != nil {
		panic(err)
	}
	return labels
}()

var preferenceSections = []struct{ key, label string }{
	{"general", "settings.general"},
	{"appearance", "settings.appearance"},
	{"terminal", "settings.page_terminal"},
	{"input", "sync_account.preference_input"},
	{"sessions", "settings.page_sessions"},
	{"remote", "settings.rdp_section"},
	{"security", "settings.security"},
}

type preferenceChoice struct {
	Value string
	Label string
}

type preferenceRow struct {
	preferenceDefinition
	Key, Name, Value, AccountValue, Fingerprint, Help string
	DeviceStatus, LocalValue                          string
	Present, Editing                                  bool
	Options                                           []preferenceChoice
}

type preferenceGroup struct {
	Key, Name string
	Rows      []preferenceRow
	Open      bool
}

type preferenceEditorState struct {
	key     string
	draft   *string
	editing bool
}

func preferenceFingerprint(value string, present bool) string {
	if !present {
		return "unset"
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func preferenceChoiceLabel(locale, key, value string) string {
	switch key {
	case "locale":
		for _, language := range portalLanguages {
			if value == language.Code {
				return language.Name
			}
		}
	case "systemNotifications":
		if value == "background" {
			return translate(locale, "In the background")
		}
	case "tabStyle":
		switch value {
		case "rounded":
			return translate(locale, "Rounded corners")
		case "pill":
			return translate(locale, "Pills")
		}
	case "tabColors":
		switch value {
		case "set":
			return translate(locale, "Only tab colours set")
		case "folder-icons":
			return translate(locale, "Also folder icon colours")
		case "tags":
			return translate(locale, "Also folder icon and tag colours")
		}
	case "updateChannel":
		if value == "prerelease" {
			return translate(locale, "Pre-release")
		}
	}
	switch value {
	case "true":
		return translate(locale, "On")
	case "false":
		return translate(locale, "Off")
	}
	if value == "" {
		return translate(locale, "Empty")
	}
	return translate(locale, strings.ToUpper(value[:1])+strings.ReplaceAll(value[1:], "-", " "))
}

func preferenceHelp(locale, key, kind string, choices []string) string {
	switch key {
	case "themeId", "themeLight", "themeDark", "terminalThemeId":
		return translate(locale, "Enter a theme ID. The device must have that theme installed. An empty value uses the built-in selection.")
	case "fontFamily":
		return translate(locale, "Enter a font family available on your devices.")
	case "uiZoom":
		return translate(locale, "1 is 100%.")
	case "terminalScrollback":
		return translate(locale, "Number of lines. Use 0 for unlimited. Phones and tablets cap scrollback at 50,000 lines.")
	case "sessionLogFolder":
		return translate(locale, "Use a folder that exists on each device that syncs this setting. Leave empty for the app's default folder.")
	case "startLayout":
		return translate(locale, "Enter the name of a saved layout. Layouts are kept on each device, so a device without a layout of that name opens none. Leave empty to open none.")
	}
	switch kind {
	case "list", "nullableList":
		if kind == "nullableList" {
			return translate(locale, "Enter a JSON list of quoted keys in the order you want. Available keys: {0}. Enter null for the built-in selection.", strings.Join(choices, ", "))
		}
		return translate(locale, "Enter a JSON list of quoted keys in the order you want. Available keys: {0}.", strings.Join(choices, ", "))
	case "point":
		return translate(locale, `Enter a position such as {"x":0.9,"y":0.1}, with both coordinates between 0 and 1. Enter null for the built-in position.`)
	case "shortcuts":
		return translate(locale, `Enter shortcuts by action ID, for example {"zoom.in":["Mod+="]}.`)
	}
	return ""
}

func preferenceGroups(locale string, values map[string]string, report *store.DevicePreferenceReport, edit preferenceEditorState) []preferenceGroup {
	groups := make([]preferenceGroup, 0, len(preferenceSections))
	for _, section := range preferenceSections {
		group := preferenceGroup{Key: section.key, Name: translate(locale, preferenceLabels[section.label]), Open: edit.key == "" && section.key == "general"}
		for key, definition := range preferenceCatalog {
			if definition.Group != section.key {
				continue
			}
			row := preferenceRow{preferenceDefinition: definition, Key: key, Name: translate(locale, preferenceLabels[definition.Label])}
			row.Value, row.Present = values[key]
			row.Fingerprint = preferenceFingerprint(row.Value, row.Present)
			row.AccountValue = translate(locale, "Not set")
			if row.Present {
				row.AccountValue = row.Value
				if definition.Kind == "boolean" || definition.Kind == "enum" || row.Value == "" {
					row.AccountValue = preferenceChoiceLabel(locale, key, row.Value)
				}
			}
			if key == edit.key {
				row.Editing = edit.editing
				if edit.draft != nil {
					row.Value = *edit.draft
				}
			}
			row.Help = preferenceHelp(locale, key, definition.Kind, definition.Choices)
			choices := definition.Choices
			if definition.Kind == "boolean" {
				choices = []string{"true", "false"}
			}
			if definition.Kind == "enum" || definition.Kind == "boolean" {
				for _, choice := range choices {
					row.Options = append(row.Options, preferenceChoice{choice, preferenceChoiceLabel(locale, key, choice)})
				}
			}

			if report != nil {
				if value, present := report.LocalValues[key]; present {
					row.LocalValue = preferenceChoiceLabel("en", key, value)
					if definition.Kind == "enum" || definition.Kind == "boolean" || value == "" {
						row.LocalValue = preferenceChoiceLabel(locale, key, value)
					}
				}
				switch report.Modes[key] {
				case "sync":
					row.DeviceStatus = translate(locale, "Syncs with account")
					if !report.SyncEnabled {
						row.DeviceStatus = translate(locale, "Sync paused")
					}
				case "keep_local":
					row.DeviceStatus = translate(locale, "Keep local")
				case "device_only":
					row.DeviceStatus = translate(locale, "Device only")
				case "unavailable":
					row.DeviceStatus = translate(locale, "Unavailable")
				default:
					row.DeviceStatus = translate(locale, "No report for this setting")
				}
			}
			group.Open = group.Open || key == edit.key
			group.Rows = append(group.Rows, row)
		}
		slices.SortFunc(group.Rows, func(a, b preferenceRow) int {
			return strings.Compare(a.Name, b.Name)
		})
		groups = append(groups, group)
	}
	return groups
}

func preferencesURL(deviceID, savedKey string) string {
	target := url.URL{Path: "/account/preferences"}
	query := url.Values{}
	if deviceID != "" {
		query.Set("device", deviceID)
	}
	if savedKey != "" {
		query.Set("saved", savedKey)
		target.Fragment = "preference-" + savedKey
	}
	target.RawQuery = query.Encode()
	return target.String()
}

func (p *Portal) redirectDevicePreferences(w http.ResponseWriter, r *http.Request, account store.Account) {
	device, err := p.store.FindDevice(r.Context(), account.ID, r.PathValue("id"))
	if errors.Is(err, store.ErrDevice) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	redirect(w, r, preferencesURL(device.ID, ""))
}

func (p *Portal) preferencePage(w http.ResponseWriter, r *http.Request, account store.Account, deviceID string) (page, bool) {
	data := page{Title: "Preferences", View: "preferences", Session: account.Username}
	devices, err := p.store.Devices(r.Context(), account.ID)
	if err != nil {
		fail(w, err)
		return page{}, false
	}
	data.Devices = devices
	if deviceID == "" && len(devices) > 0 {
		deviceID = devices[0].ID
	}
	if deviceID != "" {
		device, err := p.store.DevicePreferences(r.Context(), account.ID, deviceID)
		if errors.Is(err, store.ErrDevice) {
			http.NotFound(w, r)
			return page{}, false
		}
		if err != nil {
			fail(w, err)
			return page{}, false
		}
		data.DevicePreferences = &device
	}
	return data, true
}

func (p *Portal) accountPreferences(w http.ResponseWriter, r *http.Request, account store.Account) {
	data, ok := p.preferencePage(w, r, account, r.URL.Query().Get("device"))
	if !ok {
		return
	}
	snapshot, err := p.store.Preferences(r.Context(), store.PreferenceOwner{AccountID: account.ID})
	if err != nil {
		fail(w, err)
		return
	}
	key := r.URL.Query().Get("saved")
	if _, ok := preferenceCatalog[key]; ok {
		data.Message = "Preference saved."
	}
	p.renderAccountPreferences(w, r, http.StatusOK, data, snapshot, preferenceEditorState{key: key})
}

func (p *Portal) renderAccountPreferences(w http.ResponseWriter, r *http.Request, status int, data page, snapshot store.Preferences, edit preferenceEditorState) {
	data.EditorRevision = snapshot.Revision
	var report *store.DevicePreferenceReport
	if data.DevicePreferences != nil {
		report = data.DevicePreferences.Report
	}
	data.PreferenceGroups = preferenceGroups(requestLanguage(r), snapshot.Values, report, edit)
	p.render(w, r, status, data)
}

func (p *Portal) saveAccountPreference(w http.ResponseWriter, r *http.Request, account store.Account) {
	key := r.PathValue("key")
	definition, ok := preferenceCatalog[key]
	if !ok || definition.Kind == "local" {
		http.NotFound(w, r)
		return
	}
	if !p.parseLimitedForm(w, r, 128<<10) {
		return
	}
	revision, err := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	if err != nil || revision < 0 {
		localizedError(w, r, "Invalid preference revision.", http.StatusBadRequest)
		return
	}
	deviceID := r.PostForm.Get("device")
	data, ok := p.preferencePage(w, r, account, deviceID)
	if !ok {
		return
	}
	owner := store.PreferenceOwner{AccountID: account.ID}
	action := r.PostForm.Get("action")
	var value *string
	if action == "save" && len(r.PostForm["value"]) == 1 {
		input := r.PostForm.Get("value")
		value = &input
	} else if action != "clear" {
		localizedError(w, r, "Invalid preference action.", http.StatusBadRequest)
		return
	}
	if value != nil && !definition.accepts(*value) {
		snapshot, err := p.store.Preferences(r.Context(), owner)
		if err != nil {
			fail(w, err)
			return
		}
		data.Error = "Check the value for {0}."
		locale := requestLanguage(r)
		data.ErrorArgs = []any{translate(locale, preferenceLabels[definition.Label])}
		p.renderAccountPreferences(w, r, http.StatusBadRequest, data, snapshot, preferenceEditorState{key: key, draft: value, editing: true})
		return
	}
	var snapshot store.Preferences
	for range 3 {
		var conflict bool
		snapshot, conflict, err = p.store.PatchPreferences(r.Context(), owner, revision, map[string]*string{key: value})
		if err != nil {
			fail(w, err)
			return
		}
		if !conflict {
			redirect(w, r, preferencesURL(deviceID, key))
			return
		}
		current, exists := snapshot.Values[key]
		if preferenceFingerprint(current, exists) != r.PostForm.Get("original") {
			break
		}
		revision = snapshot.Revision
	}
	data.Error = "Preferences changed while you were editing. Review the latest value and try again."
	p.renderAccountPreferences(w, r, http.StatusConflict, data, snapshot, preferenceEditorState{key: key, editing: true})
}
