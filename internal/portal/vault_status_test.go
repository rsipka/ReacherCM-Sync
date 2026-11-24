package portal

import (
	"strings"
	"testing"
)

func TestVaultDisplayNameUsesBoundedFormatOneHeader(t *testing.T) {
	const id = "70000000-0000-4000-8000-000000000041"
	const prefix = `{"format":1,"header":[{"t":"` + id + `"},{"t":"`
	bundle := prefix + ` Team <Lab> "}],"body":"` + strings.Repeat("a", 32<<10) + `"}`
	if got := vaultDisplayName([]byte(bundle), id); got != "Team <Lab>" {
		t.Fatalf("display name = %q", got)
	}
	for _, invalid := range []string{
		"opaque test bundle",
		strings.Replace(bundle, "format\":1", "format\":2", 1),
		strings.Replace(bundle, id, "other-vault", 1),
		prefix + strings.Repeat("x", 17<<10),
		prefix + `test\u0000value"}]}`,
	} {
		if got := vaultDisplayName([]byte(invalid), id); got != "" {
			t.Fatalf("returned display name from an unsupported header: %q", got)
		}
	}
}
