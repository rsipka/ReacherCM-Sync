package portal

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestServerInfoListsFeatures(t *testing.T) {
	data, err := json.Marshal(currentServerInfo())
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Version  string   `json:"version"`
		Commit   string   `json:"commit"`
		Features []string `json:"features"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Version == "" || decoded.Commit == "" {
		t.Fatalf("server info misses its build: %s", data)
	}
	for _, feature := range []string{"preferences", "terminal_history", "vault_restore"} {
		if !slices.Contains(decoded.Features, feature) {
			t.Fatalf("feature %q missing from %v", feature, decoded.Features)
		}
	}
	seen := map[string]bool{}
	for _, feature := range serverFeatures {
		if seen[feature] {
			t.Fatalf("feature %q listed twice", feature)
		}
		seen[feature] = true
	}
}
