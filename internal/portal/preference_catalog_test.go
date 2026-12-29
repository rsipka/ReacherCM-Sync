package portal

import (
	"slices"
	"strings"
	"testing"
)

func TestPreferenceCatalogValidation(t *testing.T) {
	for _, tc := range []struct {
		key, wire string
		valid     bool
	}{
		{"theme", "dark", true},
		{"theme", "custom", false},
		{"themeId", "", true},
		{"fontSize", "18", true},
		{"fontSize", "18.5", false},
		{"fontSize", "99", false},
		{"compactLayout", "false", true},
		{"compactLayout", `"false"`, false},
		{"compactLayout", "null", false},
		{"uiZoom", "1.25", true},
		{"uiZoom", "-1", false},
		{"terminalHighlightKinds", `["error","ipv6"]`, true},
		{"terminalHighlightKinds", `["unknown"]`, false},
		{"mobileBarShow", "auto", true},
		{"mobileBarShow", "always", true},
		{"mobileBarShow", "never", true},
		{"mobileBarShow", "hidden", false},
		{"atuinLocal", "false", true},
		{"atuinLocal", `"yes"`, false},
		{"tabStyle", "rounded", true},
		{"tabStyle", "square", false},
		{"tabColors", "folder-icons", true},
		{"terminalGutterPhones", "true", true},
		{"lockWhenHidden", "false", true},
		{"lockWhenHidden", "1", false},
		{"showNews", "true", true},
		{"showNews", `"on"`, false},
		{"terminalGutterPhones", `"yes"`, false},
		{"tabColors", "rainbow", false},
		{"titlebarButtons", "left", true},
		{"updateChannel", "nightly", true},
		{"updateChannel", "beta", false},
		{"mobileBarKeys", "null", true},
		{"mobileBarKeys", `["esc","sym:|"]`, true},
		{"mobileBarKeys", "[]", false},
		{"keyboardShortcuts", `{"zoom.in":["Mod+="]}`, true},
		{"keyboardShortcuts", `{"zoom.in":"Mod+="}`, false},
		{"rdpFullscreenButtonAt", `{"x":0.25,"y":0.8}`, true},
		{"rdpFullscreenButtonAt", `{"x":null,"y":0.8}`, false},
		{"rdpFullscreenButtonAt", `{"x":1.2,"y":0.8}`, false},
		{"terminalHighlightCustom", strings.Repeat("á", 8193), false},
		{"defaultShell", "/example", false},
		{"sessionLogFolder", "/example", true},
		{"sessionLogFolder", "", true},
		{"sessionLogFolder", strings.Repeat("x", 4097), false},
		{"startLayout", "Desk", true},
		{"startLayout", "", true},
		{"startLayout", strings.Repeat("x", 513), false},
		{"pendingTursoApiToken", "example", false},
	} {
		if got := validPreferenceChanges(map[string]*string{tc.key: &tc.wire}); got != tc.valid {
			t.Errorf("%s (%d bytes): valid = %v, want %v", tc.key, len(tc.wire), got, tc.valid)
		}
	}
	if !validPreferenceChanges(map[string]*string{"fontSize": nil}) ||
		validPreferenceChanges(map[string]*string{"defaultShell": nil}) {
		t.Fatal("resets should be accepted only for supported preferences")
	}
	for key, definition := range preferenceCatalog {
		if slices.Contains(supportedPreferences, key) != (definition.Kind != "local") {
			t.Errorf("incorrect capability for %s", key)
		}
	}
}
