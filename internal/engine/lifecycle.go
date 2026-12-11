package engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/store"
	"github.com/redrix-dev/theseus/internal/telemetry"
)

// The incident lifecycle scheduler. Every step is deterministic code: poll
// collectors, evaluate due watches, re-evaluate reported remediations. The
// only model involvement is a wake: an escalation, within the watch's wake
// budget, sends a fixed-template message with evidence ids to the watch's
// static thread, through Send and therefore through every run-time check
// (lane, data policy, budget, the broker).

// TelemetryPack reports whether a project's pack uses the telemetry tools.
func (e *Engine) TelemetryPack(ws config.Project) (*pack.Pack, bool) {
	p, err := e.Packs.Resolve(ws.Pack, pack.LaneStatic)
	if err != nil {
		return nil, false
	}
	return p, contains(p.Tools.Catalog, "ev_query")
}

// WatchingModes are the incident modes in which watches run.
var WatchingModes = []string{"watch", "verify"}

// StartLifecycle runs LifecycleTick every interval until ctx ends.
func (e *Engine) StartLifecycle(ctx context.Context, interval time.Duration) {
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				if err := e.LifecycleTick(now.UnixMilli()); err != nil {
					log.Printf("lifecycle: %v", err)
				}
			}
		}
	}()
}

// LifecycleTick processes every telemetry project once. Errors in one project
// are journaled on it and do not stop the others.
func (e *Engine) LifecycleTick(nowMS int64) error {
	e.tickMu.Lock()
	defer e.tickMu.Unlock()
	var errs []string
	for _, ws := range e.Cfg.Get().Projects {
		if _, ok := e.TelemetryPack(ws); !ok {
			continue
		}
		if err := e.tickProject(ws, nowMS, false); err != nil {
			errs = append(errs, ws.Name+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// TickProject runs one project's lifecycle step now, ignoring watch
// intervals (the operator's "run now").
func (e *Engine) TickProject(ws config.Project, nowMS int64) error {
	e.tickMu.Lock()
	defer e.tickMu.Unlock()
	return e.tickProject(ws, nowMS, true)
}

func (e *Engine) tickProject(ws config.Project, nowMS int64, force bool) error {
	in, err := e.DB.Incident(ws.ID)
	if errors.Is(err, store.ErrNoIncident) {
		return nil
	}
	if err != nil {
		return err
	}
	cols, err := e.DB.Collectors(ws.ID)
	if err != nil {
		return err
	}
	for _, c := range cols {
		if c.Status != "active" {
			continue
		}
		// A poll failure is recorded on the collector and surfaces as source
		// health; it is not a tick error.
		_, _ = telemetry.PollCollector(e.DB, e.Inbox, c, nowMS)
	}
	watches, err := e.DB.Watches(ws.ID)
	if err != nil {
		return err
	}
	watching := contains(WatchingModes, in.Mode)
	for _, w := range watches {
		if w.Status == "paused" && w.ExpiresAt > 0 && nowMS >= w.ExpiresAt {
			_, _ = e.DB.SetWatchStatus(ws.ID, w.ID, "expired", fmt.Sprintf("watch:%d", w.ID), "reached its expiry while paused")
			continue
		}
		if w.Status != "active" || !watching {
			continue
		}
		if !force && w.LastRunAt > 0 && nowMS-w.LastRunAt < w.IntervalSec*1000 {
			continue
		}
		if _, err := e.runWatch(ws, in, w, nowMS); err != nil {
			return err
		}
	}
	if watching {
		rems, err := e.DB.Remediations(ws.ID)
		if err != nil {
			return err
		}
		for _, r := range rems {
			if _, _, err := telemetry.RecordEvaluation(e.DB, r, in, "verifier"); err != nil {
				return err
			}
		}
	}
	return nil
}

// runWatch evaluates and commits one watch, then wakes for its escalations.
func (e *Engine) runWatch(ws config.Project, in store.Incident, w store.Watch, nowMS int64) ([]store.Escalation, error) {
	run, err := telemetry.EvaluateWatch(e.DB, w, nowMS)
	if err != nil {
		run = store.WatchRun{Err: err.Error(), At: nowMS}
	}
	stored, err := e.DB.CommitWatchRun(w, run)
	if err != nil {
		return nil, err
	}
	if !w.AutoWake || len(stored) == 0 {
		return stored, nil
	}
	for i, esc := range stored {
		ok, err := e.DB.ClaimWake(w, esc.ID)
		if err != nil {
			return stored, err
		}
		if !ok {
			stored[i].WakeStatus = "budget_exhausted"
			continue
		}
		stored[i].WakeStatus, stored[i].ThreadID = e.wake(ws, w, esc)
		// One wake per run: the investigation sees every escalation of the
		// run through ev_ tools; waking once per escalation would multiply
		// model calls for one batch of evidence.
		for j := i + 1; j < len(stored); j++ {
			_ = e.DB.RecordWake(w, stored[j].ID, stored[i].ThreadID, "covered_by_escalation_"+fmt.Sprint(esc.ID))
			stored[j].WakeStatus = "covered_by_escalation_" + fmt.Sprint(esc.ID)
		}
		break
	}
	return stored, nil
}

// wake sends the escalation to the watch's thread. A refusal (data policy,
// a run already in progress) is recorded, never swallowed.
func (e *Engine) wake(ws config.Project, w store.Watch, esc store.Escalation) (status, threadID string) {
	threadID = w.ThreadID
	if threadID == "" {
		threadID = fmt.Sprintf("watch-%s-%d", ws.ID, w.ID)
	}
	if _, err := e.DB.Thread(threadID); err != nil {
		if err := e.DB.CreateThread(store.Thread{ID: threadID, ProjectID: ws.ID, Title: "watch: " + w.Name, SessionID: threadID, Kind: "static"}); err != nil {
			status = "wake_failed: " + err.Error()
			_ = e.DB.RecordWake(w, esc.ID, threadID, status)
			return status, threadID
		}
	}
	status = "woken"
	if err := e.Send(threadID, telemetry.WakeMessage(w, esc)); err != nil {
		status = "wake_failed: " + err.Error()
	}
	_ = e.DB.RecordWake(w, esc.ID, threadID, status)
	return status, threadID
}

// RunWatchNow evaluates one watch immediately (operator action), whatever its
// interval, provided the incident is in a watching mode.
func (e *Engine) RunWatchNow(ws config.Project, id int64, nowMS int64) ([]store.Escalation, error) {
	e.tickMu.Lock()
	defer e.tickMu.Unlock()
	in, err := e.DB.Incident(ws.ID)
	if err != nil {
		return nil, err
	}
	if !contains(WatchingModes, in.Mode) {
		return nil, fmt.Errorf("watches run only in %s mode; the incident is in %s", strings.Join(WatchingModes, " or "), in.Mode)
	}
	w, err := e.DB.Watch(ws.ID, id)
	if err != nil {
		return nil, err
	}
	if w.Status != "active" {
		return nil, fmt.Errorf("watch %d is %s", id, w.Status)
	}
	return e.runWatch(ws, in, w, nowMS)
}
