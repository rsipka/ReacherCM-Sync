package portal

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"net/http"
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
	Key, Name, Value, Fingerprint, Status, Help string
	Present                                     bool
	Options                                     []preferenceChoice
}

type preferenceGroup struct {
	Key, Name string
	Rows      []preferenceRow
	Open      bool
}

type preferenceEditorState struct {
	key   string
	draft *string
}

func preferenceFingerprint(value string, present bool) string {
	if !present {
		return "unset"
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func preferenceChoiceLabel(key, value string) string {
	switch key {
	case "locale":
		return map[string]string{"en": "English", "cs": "Čeština", "de": "Deutsch", "es": "Español", "fr": "Français", "el": "Ελληνικά", "it": "Italiano", "bg": "Български", "ru": "Русский", "zh": "中文"}[value]
	case "systemNotifications":
		if value == "background" {
			return "In the background"
		}
	}
	switch value {
	case "true":
		return "On"
	case "false":
		return "Off"
	}
	if value == "" {
		return "Empty"
	}
	return strings.ToUpper(value[:1]) + strings.ReplaceAll(value[1:], "-", " ")
}

func preferenceHelp(key, kind string, choices []string) string {
	switch key {
	case "theme":
		return "Also controls the appearance of this portal."
	case "themeId", "themeLight", "themeDark", "terminalThemeId":
		return "Enter a theme ID. The device must have that theme installed. An empty value uses the built-in selection."
	case "fontFamily":
		return "Enter a font family available on your devices."
	case "uiZoom":
		return "1 is 100%."
	case "terminalScrollback":
		return "Number of lines. Use 0 for unlimited. Phones and tablets cap scrollback at 50,000 lines."
	case "sessionLogFolder":
		return "Use a folder that exists on each device that syncs this setting. Leave empty for the app's default folder."
	}
	switch kind {
	case "list", "nullableList":
		hint := "Enter a JSON list of quoted keys in the order you want. Available keys: " + strings.Join(choices, ", ") + "."
		if kind == "nullableList" {
			hint += " Enter null for the built-in selection."
		}
		return hint
	case "point":
		return `Enter a position such as {"x":0.9,"y":0.1}, with both coordinates between 0 and 1. Enter null for the built-in position.`
	case "shortcuts":
		return `Enter shortcuts by action ID, for example {"zoom.in":["Mod+="]}.`
	}
	return ""
}

func preferenceGroups(values map[string]string, report *store.DevicePreferenceReport, edit preferenceEditorState) []preferenceGroup {
	groups := make([]preferenceGroup, 0, len(preferenceSections))
	for _, section := range preferenceSections {
		group := preferenceGroup{Key: section.key, Name: preferenceLabels[section.label], Open: edit.key == "" && section.key == "general"}
		for key, definition := range preferenceCatalog {
			if definition.Group != section.key {
				continue
			}
			row := preferenceRow{preferenceDefinition: definition, Key: key, Name: preferenceLabels[definition.Label]}
			if report == nil {
				row.Value, row.Present = values[key]
				row.Fingerprint = preferenceFingerprint(row.Value, row.Present)
				if key == edit.key && edit.draft != nil {
					row.Value = *edit.draft
				}
				row.Help = preferenceHelp(key, definition.Kind, definition.Choices)
				choices := definition.Choices
				if definition.Kind == "boolean" {
					choices = []string{"true", "false"}
				}
				if definition.Kind == "enum" || definition.Kind == "boolean" {
					for _, choice := range choices {
						row.Options = append(row.Options, preferenceChoice{choice, preferenceChoiceLabel(key, choice)})
					}
				}
			} else {
				row.Value, row.Present = report.LocalValues[key]
				if row.Present {
					row.Value = preferenceChoiceLabel(key, row.Value)
				}
				switch report.Modes[key] {
				case "sync":
					row.Status = "Sync"
					if !report.SyncEnabled {
						row.Status = "Sync paused"
					}
				case "keep_local":
					row.Status = "Keep local"
				case "device_only":
					row.Status = "Device only"
				case "unavailable":
					row.Status = "Unavailable on this device"
				default:
					row.Status = "No report for this setting"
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

func (p *Portal) accountPreferences(w http.ResponseWriter, r *http.Request, account store.Account) {
	snapshot, err := p.store.Preferences(r.Context(), store.PreferenceOwner{AccountID: account.ID})
	if err != nil {
		fail(w, err)
		return
	}
	data := page{Title: "Preferences", View: "account-preferences", Session: account.Username}
	key := r.URL.Query().Get("saved")
	if _, ok := preferenceCatalog[key]; ok {
		data.Message = "Preference saved."
	}
	p.renderAccountPreferences(w, r, http.StatusOK, data, snapshot, preferenceEditorState{key: key})
}

func (p *Portal) renderAccountPreferences(w http.ResponseWriter, r *http.Request, status int, data page, snapshot store.Preferences, edit preferenceEditorState) {
	data.EditorRevision = snapshot.Revision
	data.PreferenceGroups = preferenceGroups(snapshot.Values, nil, edit)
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
		http.Error(w, "Invalid preference revision.", http.StatusBadRequest)
		return
	}
	data := page{Title: "Preferences", View: "account-preferences", Session: account.Username}
	owner := store.PreferenceOwner{AccountID: account.ID}
	action := r.PostForm.Get("action")
	var value *string
	if action == "save" && len(r.PostForm["value"]) == 1 {
		input := r.PostForm.Get("value")
		value = &input
	} else if action != "clear" {
		http.Error(w, "Invalid preference action.", http.StatusBadRequest)
		return
	}
	if value != nil && !definition.accepts(*value) {
		snapshot, err := p.store.Preferences(r.Context(), owner)
		if err != nil {
			fail(w, err)
			return
		}
		data.Error = "Check the value for " + preferenceLabels[definition.Label] + "."
		p.renderAccountPreferences(w, r, http.StatusBadRequest, data, snapshot, preferenceEditorState{key: key, draft: value})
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
			redirect(w, r, "/account/preferences?saved="+key+"#preference-"+key)
			return
		}
		current, exists := snapshot.Values[key]
		if preferenceFingerprint(current, exists) != r.PostForm.Get("original") {
			break
		}
		revision = snapshot.Revision
	}
	data.Error = "Preferences changed while you were editing. Review the latest value and try again."
	p.renderAccountPreferences(w, r, http.StatusConflict, data, snapshot, preferenceEditorState{key: key})
}
