package inference

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Capability is the permission to administer inference policy. Today only
// the local operator holds it; when THESEUS gains authentication, an
// authenticated role will, and nothing in dispatch changes.
const Capability = "inference_policy.manage"

// Actor is who asks for a policy change. Agents are never given one that
// holds the capability: no tool constructs an Actor, and the engine has no
// path to the service.
type Actor struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`   // "unauthenticated_local_operator" today
	Origin       string   `json:"origin"` // ui | cli | config | api
	Capabilities []string `json:"-"`
}

// Can reports whether the actor holds a capability.
func (a Actor) Can(c string) bool { return slices.Contains(a.Capabilities, c) }

// LocalOperator is the person at the THESEUS host. There is no login: the
// record says so instead of inventing an administrator.
func LocalOperator(origin string) Actor {
	return Actor{ID: "local-operator", Kind: "unauthenticated_local_operator", Origin: origin, Capabilities: []string{Capability}}
}

// Warning is a disclosure the operator must acknowledge, verbatim.
type Warning struct {
	Kind           string   `json:"kind"` // external | network
	Version        string   `json:"version"`
	Title          string   `json:"title"`
	Body           []string `json:"body"`
	Acknowledgment string   `json:"acknowledgment"`
	Action         string   `json:"action"`
}

// ExternalWarning is shown when the authorization includes a third-party
// provider. The version changes whenever the text does; a record names the
// version the operator read.
var ExternalWarning = Warning{
	Kind: "external", Version: "external-v1",
	Title: "Authorize external AI inference?",
	Body: []string{
		"Enabling external inference authorizes Theseus to transmit permitted project information to the selected model providers.",
		"Depending on your configuration, transmitted information may include security telemetry, evidence records, conversation history, investigation findings, host identifiers, network information, user information and potentially sensitive organizational data.",
		"External providers may process, retain or otherwise handle this information according to their applicable service terms, account configuration and contractual agreements.",
		"Theseus cannot independently verify a provider's retention practices, regulatory compliance or contractual obligations.",
		"Only authorize providers and data categories that you are permitted to use. Review applicable organizational policies, client agreements and legal requirements before proceeding.",
		"This authorization will be recorded in the project decision journal. You may revoke it at any time, but revocation cannot recall information already transmitted.",
	},
	Acknowledgment: "I understand that authorized project information may leave this device and be processed by the selected external providers. I confirm that I have permission to authorize this transmission.",
	Action:         "Authorize external inference",
}

// NetworkWarning is shown when the authorization reaches only
// operator-controlled infrastructure off this host.
var NetworkWarning = Warning{
	Kind: "network", Version: "network-v1",
	Title: "Authorize network-hosted inference?",
	Body: []string{
		"This configuration permits Theseus to transmit project information to inference infrastructure outside the current device.",
		"Although the destination is declared to be self-hosted or organization-controlled, Theseus cannot independently establish its ownership, security controls or data handling practices.",
		"Ensure that the destination is authorized to receive the selected categories of project information.",
	},
	Acknowledgment: "I authorize permitted project information to be transmitted to the specified inference infrastructure.",
	Action:         "Authorize network inference",
}

// Decision kinds.
const (
	KindAuthorize = "authorize" // an acknowledged expansion
	KindRestrict  = "restrict"  // a change that permits nothing new
	KindRevoke    = "revoke"    // back to local only
	KindRejected  = "rejected"  // an attempt that was refused; changes nothing
)

// Decision is one append-only record of an authorization change or attempt.
// It holds no key, header or token: Provider has no field for one.
type Decision struct {
	Seq            int64      `json:"seq"`
	ID             string     `json:"id"`
	ProjectID      string     `json:"project_id"`
	At             int64      `json:"at"` // unix ms
	Actor          Actor      `json:"actor"`
	Kind           string     `json:"kind"`
	PrevRevision   int64      `json:"prev_revision"`
	Revision       int64      `json:"revision"`
	PrevPolicy     Policy     `json:"prev_policy"`
	Policy         Policy     `json:"policy"`
	Providers      []Provider `json:"providers"`
	WarningKind    string     `json:"warning_kind,omitempty"`
	WarningVersion string     `json:"warning_version,omitempty"`
	Acknowledged   bool       `json:"acknowledged"`
	Justification  string     `json:"justification,omitempty"`
	Reason         string     `json:"reason,omitempty"` // why a rejected attempt was refused
}

// Grant is the authorization a decision leaves in force.
func (d Decision) Grant() *Grant {
	return &Grant{DecisionID: d.ID, Revision: d.Revision, Policy: d.Policy, Providers: d.Providers, At: d.At}
}

// Store persists decisions. AddDecision must be atomic: either the record
// exists or nothing changed.
type Store interface {
	LatestGrant(projectID string) (*Grant, error)
	AddDecision(d *Decision) error
}

// ProjectView is what the service needs to know about a project.
type ProjectView struct {
	ID                     string
	Name                   string
	Requested              Policy
	PackAllowsUnrestricted bool
}

// Env is the configuration side: projects, providers, and the one write the
// service makes to the requested policy.
type Env interface {
	Project(id string) (ProjectView, error)
	Provider(profile string) (Provider, error)
	SetRequested(projectID string, p Policy) error
}

// Service is the single policy administration path. The API, the CLI and
// configuration-driven authorization all call it; nothing else writes a
// decision.
type Service struct {
	Store Store
	Env   Env
	Now   func() time.Time
}

// Change is one requested authorization.
type Change struct {
	Policy         Policy `json:"policy"`
	Acknowledgment string `json:"acknowledgment"`
	WarningVersion string `json:"warning_version"`
	Justification  string `json:"justification"`
}

// ErrNotPermitted is returned to an actor without the capability.
var ErrNotPermitted = errors.New("not permitted: administering inference policy needs " + Capability)

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Preview says what authorizing a policy would need: the providers as they
// stand, and the warning to acknowledge (nil for a restrictive change).
func (s *Service) Preview(projectID string, p Policy) ([]Provider, *Warning, error) {
	pv, err := s.Env.Project(projectID)
	if err != nil {
		return nil, nil, err
	}
	grant, err := s.Store.LatestGrant(projectID)
	if err != nil {
		return nil, nil, err
	}
	provs, err := s.validate(pv, p)
	if err != nil {
		return nil, nil, err
	}
	return provs, requiredWarning(grant, p, provs), nil
}

// Authorize applies a policy. A material expansion needs the matching
// warning's acknowledgment, verbatim; without it the attempt is recorded as
// rejected and nothing changes. The decision is written first: if it cannot
// be persisted, the requested policy is left alone, and since dispatch needs
// a grant, nothing new is permitted either way.
func (s *Service) Authorize(projectID string, ch Change, actor Actor) (*Decision, error) {
	if !actor.Can(Capability) {
		return nil, ErrNotPermitted
	}
	pv, err := s.Env.Project(projectID)
	if err != nil {
		return nil, err
	}
	grant, err := s.Store.LatestGrant(projectID)
	if err != nil {
		return nil, fmt.Errorf("read the current authorization: %w", err)
	}
	d := &Decision{
		ID: newID(), ProjectID: projectID, At: s.now().UnixMilli(), Actor: actor,
		Policy: normalize(ch.Policy), Justification: strings.TrimSpace(ch.Justification),
	}
	if grant != nil {
		d.PrevRevision, d.PrevPolicy = grant.Revision, grant.Policy
	} else {
		d.PrevPolicy = Policy{Preset: LocalOnly}
	}
	provs, verr := s.validate(pv, d.Policy)
	d.Providers = provs
	if verr != nil {
		return s.reject(d, verr.Error())
	}
	w := requiredWarning(grant, d.Policy, provs)
	if w != nil {
		d.WarningKind, d.WarningVersion = w.Kind, w.Version
		switch {
		case ch.WarningVersion != w.Version:
			return s.reject(d, fmt.Sprintf("this change needs the %q warning, version %s, to be read and acknowledged", w.Title, w.Version))
		case strings.TrimSpace(ch.Acknowledgment) != w.Acknowledgment:
			return s.reject(d, "this change needs the acknowledgment, exactly as written, before anything is authorized")
		}
		d.Acknowledged, d.Kind = true, KindAuthorize
	} else {
		d.Kind = KindRestrict
		if d.Policy.Preset == LocalOnly {
			d.Kind = KindRevoke
		}
	}
	d.Revision = d.PrevRevision + 1
	if err := s.Store.AddDecision(d); err != nil {
		return nil, fmt.Errorf("the authorization was not recorded, so nothing changed: %w", err)
	}
	if err := s.Env.SetRequested(projectID, d.Policy); err != nil {
		// The grant exists but the project still requests its old policy;
		// the effective policy is the lesser of the two, so nothing widens.
		return d, fmt.Errorf("decision %s was recorded, but the project's requested policy could not be saved: %w", d.ID, err)
	}
	return d, nil
}

// Revoke returns a project to local only. It never needs an acknowledgment.
func (s *Service) Revoke(projectID, justification string, actor Actor) (*Decision, error) {
	return s.Authorize(projectID, Change{Policy: Policy{Preset: LocalOnly}, Justification: justification}, actor)
}

func (s *Service) reject(d *Decision, reason string) (*Decision, error) {
	d.Kind, d.Reason, d.Acknowledged = KindRejected, reason, false
	d.Revision = d.PrevRevision
	if err := s.Store.AddDecision(d); err != nil {
		return nil, fmt.Errorf("%s (and the rejected attempt could not be recorded: %v)", reason, err)
	}
	return d, errors.New(reason)
}

// validate checks a policy against the project and snapshots its providers
// as they are now, without secrets.
func (s *Service) validate(pv ProjectView, p Policy) ([]Provider, error) {
	if rank(p.Preset) == 0 || p.Preset == Unrestricted {
		return nil, fmt.Errorf("policy must be one of local_only, approved_infrastructure, approved_external")
	}
	for _, c := range p.Categories {
		if !ValidCategory(c) {
			return nil, fmt.Errorf("unknown data category %q", c)
		}
	}
	for _, r := range p.RequireRetention {
		if r == RetentionUnknown || !slices.Contains(Retentions, r) {
			return nil, fmt.Errorf("a retention requirement must name declared classes, got %q", r)
		}
	}
	if p.Preset == LocalOnly && len(p.Providers) > 0 {
		return nil, fmt.Errorf("local only authorizes no providers off this host; choose approved infrastructure or approved external providers")
	}
	if p.Preset != LocalOnly && len(p.Providers) == 0 {
		return nil, fmt.Errorf("%s needs at least one provider", PresetLabel(p.Preset))
	}
	if p.Preset != LocalOnly && len(p.Categories) == 0 {
		return nil, fmt.Errorf("%s needs at least one permitted data category", PresetLabel(p.Preset))
	}
	var out []Provider
	for _, name := range p.Providers {
		pr, err := s.Env.Provider(name)
		if err != nil {
			return out, err
		}
		out = append(out, pr)
		switch pr.Location {
		case LocUnknown:
			return out, fmt.Errorf("profile %q has no declared execution location; declare it before authorizing it", name)
		case LocLocal:
			return out, fmt.Errorf("profile %q is a local-device profile; local devices need no authorization", name)
		case LocExternal:
			if p.Preset != External {
				return out, fmt.Errorf("profile %q is an external provider; it needs the approved external providers policy", name)
			}
		}
		if len(p.RequireRetention) > 0 && !slices.Contains(p.RequireRetention, pr.Declarations.Retention) {
			return out, fmt.Errorf("profile %q declares %s, which the policy's retention requirement does not admit", name, RetentionLabel(pr.Declarations))
		}
	}
	return out, nil
}

// requiredWarning is the warning a change needs, or nil when the change
// permits nothing new. Expansion is judged against the grant in force: a
// wider preset, a new provider, a changed provider, a new category, or a
// relaxed retention requirement.
func requiredWarning(grant *Grant, p Policy, provs []Provider) *Warning {
	prev := Policy{Preset: LocalOnly}
	var prevProvs []Provider
	if grant != nil {
		prev, prevProvs = grant.Policy, grant.Providers
	}
	expands := rank(p.Preset) > rank(prev.Preset) ||
		len(diff(p.Categories, prev.Categories)) > 0 ||
		retentionRelaxed(prev.RequireRetention, p.RequireRetention)
	for _, pr := range provs {
		i := slices.IndexFunc(prevProvs, func(x Provider) bool { return x.Profile == pr.Profile })
		if i < 0 || !slices.Contains(prev.Providers, pr.Profile) || len(Changes(prevProvs[i], pr)) > 0 {
			expands = true
		}
	}
	if !expands {
		return nil
	}
	for _, pr := range provs {
		if pr.Location == LocExternal {
			w := ExternalWarning
			return &w
		}
	}
	w := NetworkWarning
	return &w
}

func normalize(p Policy) Policy {
	p.Providers = intersect(p.Providers, p.Providers)
	p.Categories = intersect(p.Categories, p.Categories)
	p.RequireRetention = intersect(p.RequireRetention, p.RequireRetention)
	if p.Preset == LocalOnly {
		p.Categories = nil
	}
	return p
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "inf-" + hex.EncodeToString(b)
}
