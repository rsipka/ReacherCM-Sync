package backup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClientToolPrefersServerMajor(t *testing.T) {
	root := t.TempDir()
	previous := clientRoot
	clientRoot = root
	t.Cleanup(func() { clientRoot = previous })

	bin := filepath.Join(root, "19", "bin")
	if err := os.MkdirAll(bin, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "pg_dump"), []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	if got, want := clientTool("pg_dump", 19), filepath.Join(bin, "pg_dump"); got != want {
		t.Fatalf("clientTool(pg_dump, 19) = %q, want %q", got, want)
	}
	if got := clientTool("pg_dump", 18); got != "pg_dump" {
		t.Fatalf("missing major should fall back to PATH, got %q", got)
	}
	if got := clientTool("pg_restore", 19); got != "pg_restore" {
		t.Fatalf("missing tool should fall back to PATH, got %q", got)
	}
	if got := clientTool("pg_dump", 0); got != "pg_dump" {
		t.Fatalf("unknown major should fall back to PATH, got %q", got)
	}
}
