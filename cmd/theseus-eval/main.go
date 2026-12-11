// Command theseus-eval runs the SecDef evaluation: the rules-only baseline
// always, and the model-driven modes against a local profile when one is
// named. It writes eval.json and eval.md to -out.
//
//	theseus-eval -out ./eval-out
//	theseus-eval -out ./eval-out -data <deck data dir> -profile qwen-local -modes single,theseus -repeats 3
//
// The profile is read from the deck's config (where its key already lives),
// never from the command line. It must be marked local.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/eval"
)

func main() {
	out := flag.String("out", "eval-out", "directory for eval.json, eval.md and the per-run stores")
	data := flag.String("data", "", "deck data directory holding config.json (model modes only)")
	profile := flag.String("profile", "", "profile name for the model modes; empty runs the baseline only")
	modes := flag.String("modes", "single,theseus", "model modes to run when -profile is set")
	repeats := flag.Int("repeats", 3, "runs per scenario for model modes")
	timeout := flag.Duration("timeout", 20*time.Minute, "per-run timeout for model modes")
	only := flag.String("only", "", "comma-separated scenario ids for model modes (default: every investigative scenario)")
	flag.Parse()

	if err := run(*out, *data, *profile, *modes, *repeats, *timeout, *only); err != nil {
		fmt.Fprintln(os.Stderr, "theseus-eval:", err)
		os.Exit(1)
	}
}

func run(out, data, profile, modes string, repeats int, timeout time.Duration, only string) error {
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	stores := filepath.Join(out, "runs")
	ctx := context.Background()
	results, err := eval.RunBaseline(ctx, stores)
	if err != nil {
		return err
	}
	notRun := map[string]string{}
	all := []string{eval.ModeSingle, eval.ModeTheseus}
	if profile == "" {
		for _, m := range all {
			notRun["model-"+m] = "no -profile given; model-driven modes need a local model and were not run"
		}
	} else {
		cfg, err := config.Open(filepath.Join(data, "config.json"))
		if err != nil {
			return err
		}
		app := cfg.Get()
		p, ok := app.Profile(profile)
		if !ok {
			return fmt.Errorf("profile %q not found in %s", profile, data)
		}
		if p, err = app.ResolveProfile(p); err != nil {
			return err
		}
		p.ConnectionID = "" // the endpoint and key are copied into the eval store's profile
		var ids []string
		if only != "" {
			ids = strings.Split(only, ",")
		}
		for _, m := range strings.Split(modes, ",") {
			m = strings.TrimSpace(m)
			rs, err := eval.RunModel(ctx, stores, eval.ModelOptions{Profile: p, Mode: m, Repeats: repeats, Timeout: timeout, Only: ids})
			results = append(results, rs...)
			if err != nil {
				notRun["model-"+m] = "stopped: " + err.Error()
				fmt.Fprintln(os.Stderr, "model mode", m, "stopped:", err)
			}
		}
	}
	header := fmt.Sprintf("Generated %s.", time.Now().UTC().Format(time.RFC3339))
	if profile != "" {
		header += fmt.Sprintf(" Model profile %q.", profile)
	}
	b, _ := json.MarshalIndent(map[string]any{"summary": eval.Summarize(results), "results": results, "not_run": notRun}, "", " ")
	if err := os.WriteFile(filepath.Join(out, "eval.json"), b, 0o600); err != nil {
		return err
	}
	md := eval.Markdown(results, notRun, header)
	if err := os.WriteFile(filepath.Join(out, "eval.md"), []byte(md), 0o600); err != nil {
		return err
	}
	fmt.Printf("%d results; wrote %s and %s\n", len(results), filepath.Join(out, "eval.json"), filepath.Join(out, "eval.md"))
	return nil
}
