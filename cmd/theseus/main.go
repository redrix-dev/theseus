// Command theseus runs the local harness: an HTTP server on localhost
// with the web UI built in.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/redrix-dev/theseus"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/redrix-dev/theseus/internal/api"
	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/engine"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/pack/secdef"
	"github.com/redrix-dev/theseus/internal/store"
	"github.com/redrix-dev/theseus/internal/telemetry"
	"github.com/redrix-dev/theseus/web"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8790", "listen address (keep it on loopback)")
	dataDir := flag.String("data", defaultDataDir(), "where config, the database and transcripts live")
	webDir := flag.String("web", "", "serve the UI from this folder instead of the built-in copy (UI development)")
	inbox := flag.String("inbox", "", "directory collectors may read (default <data>/inbox)")
	tick := flag.Duration("tick", 15*time.Second, "how often the incident lifecycle (collectors, watches, verification) runs")
	demo := flag.Bool("demo", false, "create a 'SecDef demo' project with the synthetic scenario loaded, if it does not exist")
	health := flag.Bool("healthcheck", false, "probe http://127.0.0.1:<port>/api/health and exit 0 if healthy (for container healthchecks)")
	allowBind := flag.Bool("allow-nonloopback-bind", false, "permit -addr on a non-loopback interface (containers only: requests must still carry a loopback Host header; there is no authentication)")
	ceiling := flag.String("inference-ceiling", "", "deployment maximum inference policy: local_only, approved_infrastructure or approved_external (default: no ceiling beyond each project's own)")
	authorizeInf := flag.String("authorize-inference", "", "headless: authorize the inference policy config.json requests for this project id, then exit")
	revokeInf := flag.String("revoke-inference", "", "headless: return this project id to local-only inference, then exit")
	ack := flag.String("acknowledge", "", "with -authorize-inference: the warning's acknowledgment sentence, verbatim")
	justification := flag.String("justification", "", "with -authorize-inference or -revoke-inference: why, recorded in the decision")
	licenses := flag.Bool("licenses", false, "print the license and third-party notices this binary ships with, then exit")
	flag.Parse()

	if *licenses {
		fmt.Print(theseus.License, "\n\n", theseus.Notices)
		return
	}
	if *health {
		os.Exit(healthcheck(*addr))
	}
	if *authorizeInf != "" || *revokeInf != "" {
		os.Exit(policyCLI(os.Stdout, *dataDir, *authorizeInf, *revokeInf, *ack, *justification))
	}
	inferenceCeiling = inference.Preset(*ceiling)
	if *ceiling != "" && !slices.Contains(inference.Presets, inferenceCeiling) {
		fmt.Fprintln(os.Stderr, "theseus: -inference-ceiling must be local_only, approved_infrastructure or approved_external")
		os.Exit(2)
	}
	if err := checkBind(*addr, *allowBind); err != nil {
		fmt.Fprintln(os.Stderr, "theseus:", err)
		os.Exit(2)
	}

	// Only the default data dir migrates: an explicit -data flag points
	// somewhere on purpose and is obeyed as-is.
	if !flagPassed("data") {
		migrateLegacyDataDir()
	}

	if err := run(*addr, *dataDir, *webDir, *inbox, *tick, *demo); err != nil {
		fmt.Fprintln(os.Stderr, "theseus:", err)
		os.Exit(1)
	}
}

func flagPassed(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// appName names the default data directory.
const appName = "theseus"

// legacyNames are earlier names of the project, newest first; their data
// directories hold real threads, knowledge bases and recorded calls that must
// follow the rename.
var legacyNames = []string{"theseus-deck", "ghidra-deck"}

// migrateLegacyDataDir moves the newest old default data directory to the
// current one when the current one does not exist yet, so existing data
// follows the rename instead of looking lost. When both exist nothing is
// moved: the operator is told instead of having two directories silently
// merged.
func migrateLegacyDataDir() {
	base, err := os.UserConfigDir()
	if err != nil {
		return
	}
	migrateDataDir(base)
}

func migrateDataDir(base string) {
	cur := filepath.Join(base, appName)
	for _, name := range legacyNames {
		old := filepath.Join(base, name)
		oldExists, err := exists(old)
		if err != nil || !oldExists {
			continue
		}
		curExists, err := exists(cur)
		if err != nil {
			return
		}
		if curExists {
			fmt.Printf("note: both %s and %s exist; not moving anything. Move your data manually if the old one matters.\n", old, cur)
			return
		}
		if err := os.Rename(old, cur); err != nil {
			fmt.Printf("note: could not move %s to %s (%v); starting fresh in %s\n", old, cur, err, cur)
			return
		}
		fmt.Printf("moved data directory %s -> %s (threads, knowledge base and recorded calls kept)\n", old, cur)
		return
	}
}

func exists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func defaultDataDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, appName)
	}
	return appName + "-data"
}

// checkBind refuses a non-loopback listen address unless explicitly allowed.
// THESEUS has no authentication: the listen address and the Host guard are
// the access boundary.
func checkBind(addr string, allow bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("-addr %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	if !allow {
		return fmt.Errorf("-addr %q is not a loopback address; THESEUS has no authentication. Use 127.0.0.1, or pass -allow-nonloopback-bind inside a container whose port is published on the host's loopback only", addr)
	}
	return nil
}

// healthcheck probes the local health endpoint.
func healthcheck(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 1
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/api/health")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}

// demoProject creates the demonstration project once and loads the
// synthetic scenario into it. Its data is labelled SYNTHETIC wherever a
// source is shown.
func demoProject(cfg *config.Store, db *store.DB) error {
	const name = "SecDef demo"
	for _, p := range cfg.Get().Projects {
		if p.Name == name {
			return nil
		}
	}
	ws := config.DefaultProject(secdef.Pack, name, "")
	ws.Goal = "Demonstration: reconstruct the synthetic macro-dropper incident from the imported telemetry. The data is synthetic."
	if err := cfg.Update(func(a *config.App) error {
		a.Projects = append(a.Projects, ws)
		return nil
	}); err != nil {
		return err
	}
	_, err := telemetry.LoadScenario(db, ws.ID, "macro-dropper")
	if err == nil {
		fmt.Printf("demo: created project %q (%s) with the synthetic macro-dropper scenario\n", name, ws.ID)
	}
	return err
}

// inferenceCeiling is the parsed -inference-ceiling flag.
var inferenceCeiling inference.Preset

func run(addr, dataDir, webDir, inbox string, tick time.Duration, demo bool) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	if inbox == "" {
		inbox = filepath.Join(dataDir, "inbox")
	}
	if err := os.MkdirAll(inbox, 0o700); err != nil {
		return err
	}
	cfg, err := config.Open(filepath.Join(dataDir, "config.json"))
	if err != nil {
		return err
	}
	db, err := store.Open(filepath.Join(dataDir, "deck.db"))
	if err != nil {
		return err
	}
	defer db.Close()

	var ui fs.FS
	if webDir != "" {
		ui = os.DirFS(webDir)
	} else if sub, err := fs.Sub(web.Dist, "dist"); err == nil {
		ui = sub
	}

	if demo {
		if err := demoProject(cfg, db); err != nil {
			return fmt.Errorf("demo: %w", err)
		}
	}

	// SIGTERM is how a container is stopped: shut down cleanly on it too.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// reveng stays first: it is the default for projects that name no pack.
	e := engine.New(cfg, db, dataDir, pack.MustRegistry(reveng.Pack, secdef.Pack))
	e.Inbox = inbox
	e.InferenceCeiling = inferenceCeiling
	e.StartLifecycle(ctx, tick)
	srv := &api.Server{E: e, UI: ui}
	fmt.Printf("THESEUS on http://%s  (data: %s, inbox: %s)\n", addr, dataDir, inbox)
	return api.Serve(ctx, addr, srv.Handler())
}
