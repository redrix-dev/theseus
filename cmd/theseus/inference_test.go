package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/pack/secdef"
	"github.com/redrix-dev/theseus/internal/store"
)

// The headless path: a configuration that requests network inference is
// pending until the CLI records the decision, and the CLI requires the same
// verbatim acknowledgment the UI does.
func TestHeadlessAuthorizationNeedsTheAcknowledgment(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	ws := config.DefaultProject(secdef.Pack, "incident", "")
	ws.ID = "inc"
	ws.DataPolicy = "approved_infrastructure"
	ws.Inference = config.InferenceRequest{Providers: []string{"gpu"}, Categories: inference.AllCategories()}
	if err := cfg.Update(func(a *config.App) error {
		a.Profiles = []config.Profile{{Name: "gpu", Format: "openai", BaseURL: "http://10.0.0.9:1234/v1", Model: "q", Locality: "self_hosted"}}
		a.Projects = []config.Project{ws}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := policyCLI(&out, dir, "inc", "", "", "lab GPU"); code != 2 {
		t.Fatalf("exit %d without an acknowledgment:\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), inference.NetworkWarning.Acknowledgment) || !strings.Contains(out.String(), "Nothing was authorized") {
		t.Fatalf("the CLI did not show the warning:\n%s", out.String())
	}
	out.Reset()
	if code := policyCLI(&out, dir, "inc", "", "I agree", ""); code != 1 {
		t.Fatalf("exit %d with a paraphrased acknowledgment:\n%s", code, out.String())
	}
	db, err := store.Open(filepath.Join(dir, "deck.db"))
	if err != nil {
		t.Fatal(err)
	}
	if g, _ := db.LatestGrant("inc"); g != nil {
		t.Fatalf("a grant exists after refused attempts: %+v", g)
	}
	db.Close()

	out.Reset()
	if code := policyCLI(&out, dir, "inc", "", inference.NetworkWarning.Acknowledgment, "lab GPU"); code != 0 {
		t.Fatalf("exit %d with the acknowledgment:\n%s", code, out.String())
	}
	db, _ = store.Open(filepath.Join(dir, "deck.db"))
	defer db.Close()
	decs, _ := db.Decisions("inc", 0)
	// Two records: the paraphrase (rejected) and the authorization. The run
	// with no -acknowledge only displayed the warning; it attempted nothing.
	if len(decs) != 2 || decs[0].Kind != "authorize" || decs[0].Actor.Origin != "config" || decs[1].Kind != "rejected" {
		t.Fatalf("decisions: %+v", decs)
	}
}
