package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/engine"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/pack/secdef"
	"github.com/redrix-dev/theseus/internal/store"
)

// policyCLI is the headless authorization path. A configuration-driven
// deployment writes the requested policy into config.json (data_policy and
// inference); that request stays pending until this command records the
// decision, with the same warning and the same verbatim acknowledgment the UI
// requires. Revocation needs no acknowledgment.
//
//	theseus -data <dir> -authorize-inference <project id> -acknowledge "<text>" [-justification "<why>"]
//	theseus -data <dir> -revoke-inference <project id> [-justification "<why>"]
//
// Both go through the engine's policy service, the same one the API uses.
func policyCLI(out io.Writer, dataDir, authorizeID, revokeID, ack, justification string) int {
	cfg, err := config.Open(filepath.Join(dataDir, "config.json"))
	if err != nil {
		fmt.Fprintln(out, "theseus:", err)
		return 1
	}
	db, err := store.Open(filepath.Join(dataDir, "deck.db"))
	if err != nil {
		fmt.Fprintln(out, "theseus:", err)
		return 1
	}
	defer db.Close()
	e := engine.New(cfg, db, dataDir, pack.MustRegistry(reveng.Pack, secdef.Pack))
	svc := e.PolicyService()
	actor := inference.LocalOperator("cli")

	if revokeID != "" {
		d, err := svc.Revoke(revokeID, justification, actor)
		if err != nil {
			fmt.Fprintln(out, "theseus:", err)
			return 1
		}
		fmt.Fprintf(out, "Revoked: decision %s, revision %d. The project is local only.\nInformation already transmitted cannot be recalled by this change.\n", d.ID, d.Revision)
		return 0
	}

	ws, ok := cfg.Get().Project(authorizeID)
	if !ok {
		fmt.Fprintf(out, "theseus: project %s not found\n", authorizeID)
		return 1
	}
	pol := ws.RequestedInference()
	provs, warn, err := svc.Preview(ws.ID, pol)
	if err != nil {
		fmt.Fprintln(out, "theseus: the requested policy in config.json cannot be authorized:", err)
		return 1
	}
	fmt.Fprintf(out, "Project %q requests: %s\n", ws.Name, inference.PresetLabel(pol.Preset))
	for _, p := range provs {
		fmt.Fprintf(out, "  provider %s: %s at %s (%s; %s; %s)\n", p.Profile, p.Model, p.Endpoint,
			inference.LocationLabel(p.Location), inference.RetentionLabel(p.Declarations), inference.RegionLabel(p.Declarations))
	}
	if len(pol.Categories) > 0 {
		cats, _ := json.Marshal(pol.Categories)
		fmt.Fprintf(out, "  data categories: %s\n", cats)
	}
	ch := inference.Change{Policy: pol, Acknowledgment: ack, Justification: justification}
	if warn != nil {
		ch.WarningVersion = warn.Version
		fmt.Fprintf(out, "\n%s\n\n%s\n\nRequired acknowledgment (pass it verbatim with -acknowledge):\n  %s\n\n", warn.Title, strings.Join(warn.Body, "\n\n"), warn.Acknowledgment)
		if strings.TrimSpace(ack) == "" {
			fmt.Fprintln(out, "Nothing was authorized: no acknowledgment was given.")
			return 2
		}
	}
	d, err := svc.Authorize(ws.ID, ch, inference.LocalOperator("config"))
	if err != nil {
		if d != nil {
			fmt.Fprintf(out, "Refused and recorded as decision %s: %v\n", d.ID, err)
		} else {
			fmt.Fprintln(out, "theseus:", err)
		}
		return 1
	}
	fmt.Fprintf(out, "Recorded decision %s (%s), revision %d.\n", d.ID, d.Kind, d.Revision)
	return 0
}
