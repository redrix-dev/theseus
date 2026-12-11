package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeMarker(t *testing.T, dir, text string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readMarker(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The data of the newest earlier name follows the rename; an older one is
// left where it is, and an existing current directory is never overwritten.
func TestDataDirFollowsTheRename(t *testing.T) {
	base := t.TempDir()
	writeMarker(t, filepath.Join(base, "theseus-deck"), "deck")
	writeMarker(t, filepath.Join(base, "ghidra-deck"), "ghidra")

	migrateDataDir(base)
	if got := readMarker(t, filepath.Join(base, appName)); got != "deck" {
		t.Fatalf("current data dir holds %q, want the theseus-deck data", got)
	}
	if _, err := os.Stat(filepath.Join(base, "theseus-deck")); !os.IsNotExist(err) {
		t.Fatalf("theseus-deck should have moved, stat err = %v", err)
	}

	migrateDataDir(base)
	if got := readMarker(t, filepath.Join(base, appName)); got != "deck" {
		t.Fatalf("a second start replaced the data with %q", got)
	}
	if got := readMarker(t, filepath.Join(base, "ghidra-deck")); got != "ghidra" {
		t.Fatalf("ghidra-deck changed to %q", got)
	}
}

func TestOldestNameStillMigrates(t *testing.T) {
	base := t.TempDir()
	writeMarker(t, filepath.Join(base, "ghidra-deck"), "ghidra")
	migrateDataDir(base)
	if got := readMarker(t, filepath.Join(base, appName)); got != "ghidra" {
		t.Fatalf("current data dir holds %q, want the ghidra-deck data", got)
	}
}
