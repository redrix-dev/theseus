package theseus

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestNoticesCoverEveryShippedDependency fails when a Go module or a
// non-dev npm package is added without regenerating THIRD_PARTY_NOTICES.md
// (python -I scripts/third_party_notices.py). A binary that ships code whose
// license text it does not carry is out of compliance.
func TestNoticesCoverEveryShippedDependency(t *testing.T) {
	missing := []string{}
	mods, err := os.ReadFile("vendor/modules.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(mods), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "#" && f[2] != "=>" {
			if !strings.Contains(Notices, "### "+f[1]+" "+f[2]) {
				missing = append(missing, f[1]+" "+f[2])
			}
		}
	}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"packages"`
	}
	raw, err := os.ReadFile("web/package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatal(err)
	}
	for key, p := range lock.Packages {
		if key == "" || p.Dev {
			continue
		}
		name := key[strings.LastIndex(key, "node_modules/")+len("node_modules/"):]
		if !strings.Contains(Notices, "### "+name+" "+p.Version+" ") {
			missing = append(missing, name+" "+p.Version)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("THIRD_PARTY_NOTICES.md is missing %d shipped dependencies; run python -I scripts/third_party_notices.py:\n%s", len(missing), strings.Join(missing, "\n"))
	}
	if !strings.HasPrefix(License, "MIT License") {
		t.Fatal("LICENSE is not the MIT license")
	}
}
