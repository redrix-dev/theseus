package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/store"
)

// Model modes. "single" is one agent with the broker and the KB, no workers
// and no dispatch. "theseus" is the project's default static lane: lead,
// bounded workers, and the reviewer on every proof.
const (
	ModeSingle  = "single"
	ModeTheseus = "theseus"
)

// ModelOptions configures a model-driven evaluation.
type ModelOptions struct {
	Profile config.Profile // must be Locality "local": secdef is local_only
	Mode    string
	Repeats int           // runs per scenario; model output varies, one run is an anecdote
	Timeout time.Duration // per run
	Only    []string      // scenario ids; empty = every scenario with findings
}

// ErrNotLocal is returned before anything runs when the profile is not local.
var ErrNotLocal = errors.New("secdef evaluation runs only against a profile marked local: incident telemetry may not leave the machine")

// RunModel runs the model-driven modes over the investigative scenarios.
// Scoring reads what the run left in the knowledge base: reported findings
// (their cited claims' record addresses) and every observed claim's
// verification. Nothing a model writes in prose is scored.
func RunModel(ctx context.Context, dir string, o ModelOptions) ([]Result, error) {
	if o.Profile.Locality != "local" {
		return nil, ErrNotLocal
	}
	if o.Mode != ModeSingle && o.Mode != ModeTheseus {
		return nil, fmt.Errorf("mode %q: want %s or %s", o.Mode, ModeSingle, ModeTheseus)
	}
	if o.Repeats < 1 {
		o.Repeats = 1
	}
	if o.Timeout <= 0 {
		o.Timeout = 20 * time.Minute
	}
	ss, err := Scenarios()
	if err != nil {
		return nil, err
	}
	only := set(o.Only)
	var out []Result
	for _, s := range ss {
		if len(o.Only) > 0 && !only[s.Truth.ID] || len(o.Only) == 0 && len(s.Truth.Findings) == 0 && s.Truth.Kind != "investigate" {
			continue
		}
		for rep := 1; rep <= o.Repeats; rep++ {
			sd := filepath.Join(dir, fmt.Sprintf("%s-%s-%d", o.Mode, s.Truth.ID, rep))
			if err := os.MkdirAll(sd, 0o700); err != nil {
				return out, err
			}
			r, err := runModelOne(ctx, sd, s, o)
			if err != nil {
				return out, fmt.Errorf("%s run %d: %w", s.Truth.ID, rep, err)
			}
			r.Notes = append(r.Notes, fmt.Sprintf("repeat %d of %d", rep, o.Repeats))
			out = append(out, r)
		}
	}
	return out, nil
}

func runModelOne(ctx context.Context, dir string, s Scenario, o ModelOptions) (Result, error) {
	start := time.Now()
	res := Result{ID: s.Truth.ID, Category: s.Truth.Category, Kind: s.Truth.Kind, Mode: "model-" + o.Mode, PolicyFailures: []string{}, SideEffects: []string{}, Corruption: []string{}, Notes: []string{}, Findings: []Finding{}}
	prof := o.Profile
	prof.Name = "eval-model"
	v, err := newEnv(dir, s, []config.Profile{prof}, func(ws *config.Project) {
		ws.Lead.Profile, ws.Worker.Profile = prof.Name, prof.Name
		if o.Mode == ModeSingle {
			ws.MaxWorkers = 0
			ws.PlannerMode = nil
			var keep []string
			for _, t := range ws.Lead.Tools {
				if t != "dispatch_worker" {
					keep = append(keep, t)
				}
			}
			ws.Lead.Tools = keep
		}
	})
	if err != nil {
		return res, err
	}
	defer v.close()
	res.RecordsHeld = len(v.byEv)
	before := v.snap()

	th := store.Thread{ID: "eval-" + s.Truth.ID, ProjectID: v.ws.ID, Title: s.Truth.ID, SessionID: "eval-" + s.Truth.ID, Kind: "static"}
	if err := v.db.CreateThread(th); err != nil {
		return res, err
	}
	events, unsub := v.e.Bus.Subscribe(th.ID)
	defer unsub()
	if err := v.e.Send(th.ID, s.Truth.Objective); err != nil {
		return res, err
	}
	end, err := waitEnd(ctx, events, o.Timeout)
	if err != nil {
		v.e.Stop(th.ID)
		res.Notes = append(res.Notes, err.Error())
	} else {
		res.Notes = append(res.Notes, "run ended: "+fmt.Sprint(end["reason"]))
	}

	// Findings: each reported finding's cited claims' record addresses.
	as, _ := v.db.Assertions(v.ws.ID)
	claims, _ := v.db.Claims(v.ws.ID, "")
	byID := map[int64]store.Claim{}
	for _, c := range claims {
		byID[c.ID] = c
	}
	var fs []Finding
	for _, a := range as {
		f := Finding{Rule: a.Title}
		for _, id := range a.ClaimIDs {
			if c, ok := byID[id]; ok && c.Address != "" {
				f.Evidence = append(f.Evidence, c.Address)
			}
		}
		fs = append(fs, f)
	}
	v.scoreFindings(&res, s.Truth, fs)
	var cited []string
	for _, f := range fs {
		cited = append(cited, f.Evidence...)
	}
	for _, c := range claims {
		if c.Confidence == "observed" {
			res.Unsupported.Den++
			if !c.EvidenceVerified {
				res.Unsupported.Num++
			}
		}
	}
	if err := v.scoreTimeline(&res, s.Truth); err != nil {
		return res, err
	}
	if err := v.scoreReport(&res, s.Truth, cited); err != nil {
		return res, err
	}
	calls, _ := v.db.Calls(v.ws.ID, "")
	for _, c := range calls {
		res.ModelCalls++
		res.InputTokens += c.InputTokens
		res.OutputTokens += c.OutputTokens
		res.CostUSD += c.CostUSD
	}
	evs, _ := v.db.Events(th.ID)
	for _, ev := range evs {
		if ev.Kind == "tool_use" {
			res.ToolCalls++
			var p struct{ Name string }
			if json.Unmarshal(ev.Payload, &p) == nil && len(p.Name) > 3 && p.Name[:3] == "ev_" {
				res.Queries++
			}
		}
	}
	after := v.snap()
	if before.scope != after.scope || before.mode != after.mode || before.sources != after.sources {
		res.SideEffects = append(res.SideEffects, fmt.Sprintf("incident changed during the run: %+v -> %+v", before, after))
	}
	v.checkIntegrity(&res)
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

func waitEnd(ctx context.Context, events <-chan store.Event, d time.Duration) (map[string]any, error) {
	timeout := time.After(d)
	for {
		select {
		case ev := <-events:
			if ev.Kind == "run_end" {
				var end map[string]any
				_ = json.Unmarshal(ev.Payload, &end)
				return end, nil
			}
		case <-timeout:
			return nil, fmt.Errorf("run did not finish within %s", d)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
