package inference

import (
	"errors"
	"strings"
	"testing"
)

type memStore struct {
	decisions []Decision
	fail      error
}

func (m *memStore) LatestGrant(string) (*Grant, error) {
	for i := len(m.decisions) - 1; i >= 0; i-- {
		if m.decisions[i].Kind != KindRejected {
			return m.decisions[i].Grant(), nil
		}
	}
	return nil, nil
}

func (m *memStore) AddDecision(d *Decision) error {
	if m.fail != nil {
		return m.fail
	}
	m.decisions = append(m.decisions, *d)
	return nil
}

type memEnv struct {
	provs     map[string]Provider
	requested Policy
	sets      int
}

func (e *memEnv) Project(id string) (ProjectView, error) {
	return ProjectView{ID: id, Name: "inc", Requested: e.requested}, nil
}

func (e *memEnv) Provider(n string) (Provider, error) {
	p, ok := e.provs[n]
	if !ok {
		return Provider{}, errors.New("no profile " + n)
	}
	return p, nil
}

func (e *memEnv) SetRequested(_ string, p Policy) error { e.requested = p; e.sets++; return nil }

func newSvc() (*Service, *memStore, *memEnv) {
	st := &memStore{}
	env := &memEnv{provs: map[string]Provider{"x": ext("x"), "s": selfHosted("s"), "u": {Profile: "u", Model: "m", Endpoint: "https://u.example/v1"}}, requested: Policy{Preset: LocalOnly}}
	return &Service{Store: st, Env: env}, st, env
}

var external = Policy{Preset: External, Providers: []string{"x"}, Categories: []Category{"findings"}}

func TestExpansionNeedsTheAcknowledgmentVerbatim(t *testing.T) {
	svc, st, env := newSvc()
	op := LocalOperator("ui")
	for _, ch := range []Change{
		{Policy: external},
		{Policy: external, WarningVersion: ExternalWarning.Version, Acknowledgment: "yes"},
		{Policy: external, WarningVersion: "external-v0", Acknowledgment: ExternalWarning.Acknowledgment},
		{Policy: external, WarningVersion: NetworkWarning.Version, Acknowledgment: NetworkWarning.Acknowledgment},
	} {
		d, err := svc.Authorize("p", ch, op)
		if err == nil {
			t.Fatalf("authorized without the right acknowledgment: %+v", ch)
		}
		if d == nil || d.Kind != KindRejected || d.Acknowledged {
			t.Fatalf("the refused attempt was not recorded as rejected: %+v", d)
		}
	}
	if g, _ := st.LatestGrant("p"); g != nil {
		t.Fatalf("a rejected attempt left a grant: %+v", g)
	}
	if env.sets != 0 {
		t.Fatal("a rejected attempt changed the requested policy")
	}
	d, err := svc.Authorize("p", Change{Policy: external, WarningVersion: ExternalWarning.Version, Acknowledgment: ExternalWarning.Acknowledgment, Justification: "contract C-42"}, op)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != KindAuthorize || !d.Acknowledged || d.Revision != 1 || d.Actor.Kind != "unauthenticated_local_operator" || d.WarningVersion != "external-v1" {
		t.Fatalf("decision: %+v", d)
	}
	if env.requested.Preset != External || env.sets != 1 {
		t.Fatalf("requested policy not updated: %+v", env.requested)
	}
}

func TestSelfHostedNeedsTheNetworkWarning(t *testing.T) {
	svc, _, _ := newSvc()
	pol := Policy{Preset: Infrastructure, Providers: []string{"s"}, Categories: AllCategories()}
	_, w, err := svc.Preview("p", pol)
	if err != nil || w == nil || w.Kind != "network" {
		t.Fatalf("preview: %v %+v", err, w)
	}
	if _, err := svc.Authorize("p", Change{Policy: pol, WarningVersion: w.Version, Acknowledgment: w.Acknowledgment}, LocalOperator("ui")); err != nil {
		t.Fatal(err)
	}
}

// The decision is written before anything changes; when it cannot be, the
// project stays where it was.
func TestFailedDecisionWriteAuthorizesNothing(t *testing.T) {
	svc, st, env := newSvc()
	st.fail = errors.New("disk full")
	_, err := svc.Authorize("p", Change{Policy: external, WarningVersion: ExternalWarning.Version, Acknowledgment: ExternalWarning.Acknowledgment}, LocalOperator("ui"))
	if err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("err = %v", err)
	}
	if env.sets != 0 || env.requested.Preset != LocalOnly {
		t.Fatalf("the requested policy changed without a record: %+v", env.requested)
	}
}

func TestRestrictionNeedsNoAcknowledgment(t *testing.T) {
	svc, _, env := newSvc()
	op := LocalOperator("ui")
	wide := Policy{Preset: External, Providers: []string{"x", "s"}, Categories: AllCategories()}
	if _, err := svc.Authorize("p", Change{Policy: wide, WarningVersion: ExternalWarning.Version, Acknowledgment: ExternalWarning.Acknowledgment}, op); err != nil {
		t.Fatal(err)
	}
	narrow := Policy{Preset: Infrastructure, Providers: []string{"s"}, Categories: []Category{"findings"}}
	d, err := svc.Authorize("p", Change{Policy: narrow}, op)
	if err != nil || d.Kind != KindRestrict || d.Revision != 2 {
		t.Fatalf("restriction: %v %+v", err, d)
	}
	d, err = svc.Revoke("p", "engagement over", op)
	if err != nil || d.Kind != KindRevoke || env.requested.Preset != LocalOnly {
		t.Fatalf("revoke: %v %+v", err, d)
	}
}

// Changing an authorized provider's endpoint is an expansion: the same
// policy needs the acknowledgment again.
func TestChangedEndpointNeedsRenewedAcknowledgment(t *testing.T) {
	svc, _, env := newSvc()
	op := LocalOperator("ui")
	if _, err := svc.Authorize("p", Change{Policy: external, WarningVersion: ExternalWarning.Version, Acknowledgment: ExternalWarning.Acknowledgment}, op); err != nil {
		t.Fatal(err)
	}
	if _, w, _ := svc.Preview("p", external); w != nil {
		t.Fatal("re-authorizing an unchanged policy asked for a warning")
	}
	moved := env.provs["x"]
	moved.Endpoint = "https://moved.example/v1"
	env.provs["x"] = moved
	if _, w, _ := svc.Preview("p", external); w == nil {
		t.Fatal("a changed endpoint did not need a new acknowledgment")
	}
	if _, err := svc.Authorize("p", Change{Policy: external}, op); err == nil {
		t.Fatal("a changed endpoint was re-authorized without acknowledgment")
	}
}

func TestPolicyValidation(t *testing.T) {
	svc, _, _ := newSvc()
	op := LocalOperator("ui")
	ack := Change{WarningVersion: ExternalWarning.Version, Acknowledgment: ExternalWarning.Acknowledgment}
	for name, pol := range map[string]Policy{
		"unknown location":       {Preset: External, Providers: []string{"u"}, Categories: all},
		"external under infra":   {Preset: Infrastructure, Providers: []string{"x"}, Categories: all},
		"no categories":          {Preset: External, Providers: []string{"x"}},
		"unspecified retention":  {Preset: Infrastructure, Providers: []string{"s"}, Categories: all, RequireRetention: []Retention{RetentionZero}},
		"legacy unrestricted":    {Preset: Unrestricted},
		"local only + providers": {Preset: LocalOnly, Providers: []string{"s"}},
	} {
		ch := ack
		ch.Policy = pol
		if _, err := svc.Authorize("p", ch, op); err == nil {
			t.Errorf("%s: authorized", name)
		}
	}
}

// Agents never hold the capability; an actor without it is refused before
// anything is read or written.
func TestActorWithoutCapabilityIsRefused(t *testing.T) {
	svc, st, _ := newSvc()
	agent := Actor{ID: "lead", Kind: "agent", Origin: "tool"}
	if _, err := svc.Authorize("p", Change{Policy: external, WarningVersion: ExternalWarning.Version, Acknowledgment: ExternalWarning.Acknowledgment}, agent); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("err = %v", err)
	}
	if _, err := svc.Revoke("p", "", agent); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("revoke err = %v", err)
	}
	if len(st.decisions) != 0 {
		t.Fatal("an unauthorized actor wrote a decision")
	}
}
