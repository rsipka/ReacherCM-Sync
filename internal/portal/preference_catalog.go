package portal

import (
	_ "embed"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"sort"
)

// Kept in sync with src/lib/sync/preference-catalog.json in the client.
//
//go:embed preference-catalog.json
var preferenceCatalogJSON []byte

type preferenceDefinition struct {
	Label           string
	Group           string
	ReportValue     bool
	DeviceValueKind string
	Kind            string
	Choices         []string
	Min             float64
	Max             float64
	MaxBytes        int
}

var preferenceCatalog = func() map[string]preferenceDefinition {
	var catalog map[string]preferenceDefinition
	if err := json.Unmarshal(preferenceCatalogJSON, &catalog); err != nil {
		panic(err)
	}
	return catalog
}()

var supportedPreferences = func() []string {
	keys := make([]string, 0, len(preferenceCatalog))
	for key, definition := range preferenceCatalog {
		if definition.Kind != "local" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}()

var shortcutID = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

func preferenceStringList(value any, choices []string) ([]any, bool) {
	list, ok := value.([]any)
	limit := 8
	if choices != nil {
		limit = len(choices)
	}
	if !ok || len(list) > limit {
		return nil, false
	}
	for _, item := range list {
		text, ok := item.(string)
		if !ok || len(text) == 0 || len(text) > 128 || (choices != nil && !slices.Contains(choices, text)) {
			return nil, false
		}
	}
	return list, true
}

func preferenceFraction(value any) bool {
	number, ok := value.(float64)
	return ok && number >= 0 && number <= 1
}

func (d preferenceDefinition) accepts(wire string) bool {
	limit := d.MaxBytes
	if limit == 0 {
		limit = 16_384
	}
	if len(wire) > limit {
		return false
	}
	switch d.Kind {
	case "enum":
		return slices.Contains(d.Choices, wire)
	case "text", "optionalText":
		return true
	}

	var parsed any
	if err := json.Unmarshal([]byte(wire), &parsed); err != nil {
		return false
	}
	switch d.Kind {
	case "boolean":
		_, ok := parsed.(bool)
		return ok
	case "integer", "number":
		number, ok := parsed.(float64)
		return ok && number >= d.Min && number <= d.Max && (d.Kind != "integer" || math.Trunc(number) == number)
	case "list", "nullableList":
		if d.Kind == "nullableList" && parsed == nil {
			return true
		}
		list, ok := preferenceStringList(parsed, d.Choices)
		return ok && (d.Kind == "list" || len(list) > 0)
	case "point":
		if parsed == nil {
			return true
		}
		point, ok := parsed.(map[string]any)
		return ok && len(point) == 2 && preferenceFraction(point["x"]) && preferenceFraction(point["y"])
	case "shortcuts":
		bindings, ok := parsed.(map[string]any)
		if !ok || len(bindings) > 128 {
			return false
		}
		for action, chords := range bindings {
			_, ok := preferenceStringList(chords, nil)
			if !shortcutID.MatchString(action) || !ok {
				return false
			}
		}
		return true
	}
	return false
}
