package engine

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/store"
)

// evaluate is the single authorization question: may this role send this
// project's data to this profile (at this destination)? Send's preflight,
// profileFor and the per-attempt transport check all ask it, so there is one
// rule, read from the current configuration and the latest recorded grant.
func (e *Engine) evaluate(app config.App, ws config.Project, role inference.Role, prof config.Profile, dest *url.URL) (inference.Result, inference.Provider) {
	deny := func(format string, a ...any) (inference.Result, inference.Provider) {
		return inference.Result{Reason: fmt.Sprintf(format, a...)}, inference.Provider{Profile: prof.Name, Model: prof.Model}
	}
	pv, err := app.InferenceProvider(prof)
	if err != nil {
		return deny("%v", err)
	}
	p, err := e.Packs.Get(ws.Pack)
	if err != nil {
		return deny("%v", err)
	}
	grant, err := e.DB.LatestGrant(ws.ID)
	if err != nil {
		return deny("the project's authorization could not be read: %v", err)
	}
	return inference.Evaluate(inference.Request{
		Ceiling:                e.InferenceCeiling,
		PackAllowsUnrestricted: p.DataPolicy == "",
		Requested:              ws.RequestedInference(),
		Grant:                  grant,
		Provider:               pv,
		Role:                   role,
		Categories:             inference.CategoriesFor(role),
		Destination:            dest,
		Now:                    time.Now(),
	}), pv
}

// dispatchCheck re-reads the configuration on every attempt: a revocation,
// a tightened policy or an edited profile applies to the next request of a
// run already in flight, including queued workers and retries.
func (e *Engine) dispatchCheck(projectID, profile string, role inference.Role) func(*http.Request) inference.Result {
	return func(r *http.Request) inference.Result {
		app := e.Cfg.Get()
		ws, ok := app.Project(projectID)
		if !ok {
			return inference.Result{Reason: fmt.Sprintf("project %s no longer exists", projectID)}
		}
		prof, ok := app.Profile(profile)
		if !ok {
			return inference.Result{Reason: fmt.Sprintf("profile %q no longer exists", profile)}
		}
		res, _ := e.evaluate(app, ws, role, prof, r.URL)
		return res
	}
}

// providerFor builds the provider one agent uses: every HTTP attempt passes
// the dispatch check and is written to the activity log. This is the only
// way the engine reaches a model with project data.
func (e *Engine) providerFor(rc runCtx, agent string, role inference.Role, p config.Profile, session string) (llm.Provider, error) {
	cats := inference.CategoriesFor(role)
	record := func(a inference.Attempt) {
		_ = e.DB.AddDispatch(store.Dispatch{
			ProjectID: rc.ws.ID, ThreadID: rc.thread.ID, RunID: rc.runID, Agent: agent, Role: string(role),
			Profile: p.Name, Model: p.Model, Location: p.Locality, Destination: a.Destination, Categories: cats,
			Preset: string(a.Result.Effective.Preset), Revision: a.Result.Effective.Revision,
			Outcome: string(a.Outcome), Detail: a.Detail,
		})
	}
	return buildProvider(p, session, e.dispatchCheck(rc.ws.ID, p.Name, role), record)
}

// roleProfile is profileFor plus the authorization preflight: the profile a
// role runs on, refused here (before any run starts) when the project may
// not send it data.
func (e *Engine) authorizeProfile(app config.App, ws config.Project, prof config.Profile, role inference.Role) error {
	res, _ := e.evaluate(app, ws, role, prof, nil)
	if !res.Allowed {
		return &inference.DeniedError{Reason: res.Reason}
	}
	return nil
}

// probeCheck is the probe's rule: it carries a fixed synthetic prompt and no
// project data, so no project policy applies, but it still never follows a
// redirect or goes anywhere but the profile's own endpoint.
func probeCheck(endpoint string) func(*http.Request) inference.Result {
	return func(r *http.Request) inference.Result {
		return inference.Evaluate(inference.Request{
			PackAllowsUnrestricted: true,
			Provider:               inference.Provider{Profile: "probe", Endpoint: endpoint},
			Role:                   inference.RoleProbe,
			Destination:            r.URL,
		})
	}
}

// InferenceStatus is a project's inference posture as the UI shows it,
// computed from the same evaluation dispatch uses.
type InferenceStatus struct {
	Requested  inference.Policy    `json:"requested"`
	Grant      *inference.Grant    `json:"grant"`
	Effective  inference.Effective `json:"effective"`
	Label      string              `json:"label"`
	Tone       string              `json:"tone"` // neutral | network | external | blocked | pending
	Disclosure string              `json:"disclosure,omitempty"`
	Roles      []RoleVerdict       `json:"roles"`
	Ceiling    inference.Preset    `json:"ceiling,omitempty"`
}

// RoleVerdict is whether one role's profile may run now.
type RoleVerdict struct {
	Role       inference.Role       `json:"role"`
	Profile    string               `json:"profile"`
	Location   inference.Location   `json:"location"`
	Allowed    bool                 `json:"allowed"`
	Reason     string               `json:"reason,omitempty"`
	Categories []inference.Category `json:"categories"`
}

// InferenceStatus reports what the project's roles may do right now.
func (e *Engine) InferenceStatus(ws config.Project) (InferenceStatus, error) {
	app := e.Cfg.Get()
	grant, err := e.DB.LatestGrant(ws.ID)
	if err != nil {
		return InferenceStatus{}, err
	}
	p, err := e.Packs.Get(ws.Pack)
	if err != nil {
		return InferenceStatus{}, err
	}
	st := InferenceStatus{Requested: ws.RequestedInference(), Grant: grant, Ceiling: e.InferenceCeiling, Roles: []RoleVerdict{}}
	st.Effective = inference.EffectivePolicy(inference.Request{
		Ceiling: e.InferenceCeiling, PackAllowsUnrestricted: p.DataPolicy == "", Requested: st.Requested, Grant: grant,
	})
	roles := []struct {
		r        inference.Role
		role     config.Role
		fallback string
		used     bool
	}{
		{inference.RoleLead, ws.Lead, "", true},
		{inference.RoleWorker, ws.Worker, ws.Lead.Profile, ws.MaxWorkers > 0 || ws.Planner()},
		{inference.RoleReviewer, ws.Lead, "", ws.Review()},
		{inference.RolePlanner, ws.Lead, "", ws.Planner()},
	}
	blocked := false
	for _, r := range roles {
		if !r.used {
			continue
		}
		prof, err := e.roleProfile(app, r.role, r.fallback)
		v := RoleVerdict{Role: r.r, Profile: prof.Name, Location: inference.Location(prof.Locality), Categories: inference.CategoriesFor(r.r)}
		if err != nil {
			v.Reason = err.Error()
		} else if res, _ := e.evaluate(app, ws, r.r, prof, nil); res.Allowed {
			v.Allowed = true
		} else {
			v.Reason = res.Reason
		}
		blocked = blocked || !v.Allowed
		st.Roles = append(st.Roles, v)
	}
	switch {
	case st.Effective.Pending:
		st.Label, st.Tone = "Authorization required", "pending"
	case blocked:
		st.Label, st.Tone = "Inference blocked by policy", "blocked"
	case st.Effective.Preset == inference.External:
		st.Label, st.Tone = "External inference authorized", "external"
	case st.Effective.Preset == inference.Infrastructure:
		st.Label, st.Tone = "Network inference authorized", "network"
	case st.Effective.Preset == inference.Unrestricted:
		st.Label, st.Tone = "Unrestricted (legacy)", "external"
	default:
		st.Label, st.Tone = "Local only", "neutral"
	}
	if st.Effective.Preset == inference.External || st.Effective.Preset == inference.Unrestricted {
		st.Disclosure = "Authorized project information may be transmitted to approved external model providers."
		if st.Effective.Preset == inference.Unrestricted {
			st.Disclosure = "This project has no inference policy: project information is sent to whichever model profile its roles use, wherever it runs."
		}
	}
	return st, nil
}

// roleProfile resolves a role's profile name exactly as a run does.
func (e *Engine) roleProfile(app config.App, role config.Role, fallback string) (config.Profile, error) {
	name := role.Profile
	if name == "" {
		name = fallback
	}
	if name == "" && len(app.Profiles) > 0 {
		name = app.Profiles[0].Name
	}
	p, ok := app.Profile(name)
	if !ok {
		return config.Profile{Name: name}, fmt.Errorf("no model profile %q; add one in Settings", name)
	}
	return p, nil
}

// IsDenied reports whether a run or call failed on inference policy.
func IsDenied(err error) bool { return errors.As(err, new(*inference.DeniedError)) }
