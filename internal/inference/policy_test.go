package inference

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func ext(name string) Provider {
	return Provider{Profile: name, Model: "m", Endpoint: "https://api.example.com/v1", Location: LocExternal,
		Declarations: Declarations{Retention: RetentionZero}}
}

func selfHosted(name string) Provider {
	return Provider{Profile: name, Model: "m", Endpoint: "http://10.0.0.5:1234/v1", Location: LocSelfHosted}
}

func local(name string) Provider {
	return Provider{Profile: name, Model: "m", Endpoint: "http://127.0.0.1:1234/v1", Location: LocLocal}
}

func grantFor(p Policy, provs ...Provider) *Grant {
	return &Grant{DecisionID: "inf-test", Revision: 1, Policy: p, Providers: provs}
}

func req(requested Policy, g *Grant, p Provider, role Role) Request {
	return Request{Requested: requested, Grant: g, Provider: p, Role: role, Categories: CategoriesFor(role), Now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
}

var all = AllCategories()

func TestUnknownLocationFailsClosedUnderEveryPolicy(t *testing.T) {
	p := ext("x")
	p.Location = LocUnknown
	for _, preset := range Presets {
		pol := Policy{Preset: preset, Providers: []string{"x"}, Categories: all}
		r := Evaluate(req(pol, grantFor(pol, p), p, RoleLead))
		if r.Allowed || !strings.Contains(r.Reason, "no declared execution location") {
			t.Fatalf("%s: unknown location allowed: %+v", preset, r)
		}
	}
}

func TestLocalDeviceMustBeLoopback(t *testing.T) {
	r := Evaluate(req(Policy{Preset: LocalOnly}, nil, local("l"), RoleLead))
	if !r.Allowed || !r.RequireLoopback {
		t.Fatalf("a loopback local profile was refused: %+v", r)
	}
	lan := local("l")
	lan.Endpoint = "http://192.168.1.20:1234/v1"
	if r := Evaluate(req(Policy{Preset: LocalOnly}, nil, lan, RoleLead)); r.Allowed {
		t.Fatal("a profile declared local but pointing at the LAN was allowed")
	}
	named := local("l")
	named.Endpoint = "http://my-gpu-box:1234/v1" // a name is not trusted to resolve locally
	if r := Evaluate(req(Policy{Preset: LocalOnly}, nil, named, RoleLead)); r.Allowed {
		t.Fatal("a non-localhost hostname passed as local")
	}
}

// A request in the config is not an authorization: with no grant, the
// effective policy stays local only and the expansion is pending.
func TestRequestedPolicyWithoutGrantIsPending(t *testing.T) {
	pol := Policy{Preset: External, Providers: []string{"x"}, Categories: all}
	r := Evaluate(req(pol, nil, ext("x"), RoleLead))
	if r.Allowed {
		t.Fatal("an external provider was allowed with no recorded authorization")
	}
	if r.Effective.Preset != LocalOnly || !r.Effective.Pending {
		t.Fatalf("effective %+v", r.Effective)
	}
}

func TestSelfHostedNeedsInfrastructureAndApproval(t *testing.T) {
	sh := selfHosted("s")
	if r := Evaluate(req(Policy{Preset: LocalOnly}, nil, sh, RoleLead)); r.Allowed {
		t.Fatal("self-hosted allowed under local only")
	}
	pol := Policy{Preset: Infrastructure, Providers: []string{"s"}, Categories: all}
	if r := Evaluate(req(pol, grantFor(pol, sh), sh, RoleLead)); !r.Allowed {
		t.Fatalf("authorized self-hosted refused: %s", r.Reason)
	}
	other := selfHosted("other")
	if r := Evaluate(req(pol, grantFor(pol, sh), other, RoleLead)); r.Allowed {
		t.Fatal("an unapproved self-hosted profile was allowed")
	}
	if r := Evaluate(req(pol, grantFor(pol, sh), ext("s"), RoleLead)); r.Allowed {
		t.Fatal("an external provider was allowed under approved infrastructure")
	}
}

func TestAuthorizedProviderThatChangedIsRefused(t *testing.T) {
	pol := Policy{Preset: External, Providers: []string{"x"}, Categories: all}
	g := grantFor(pol, ext("x"))
	moved := ext("x")
	moved.Endpoint = "https://other.example.net/v1"
	r := Evaluate(req(pol, g, moved, RoleLead))
	if r.Allowed || !strings.Contains(r.Reason, "endpoint") {
		t.Fatalf("an endpoint change kept its authorization: %+v", r)
	}
	relaxed := ext("x")
	relaxed.Declarations.Retention = RetentionStandard
	if r := Evaluate(req(pol, g, relaxed, RoleLead)); r.Allowed {
		t.Fatal("a retention change kept its authorization")
	}
}

func TestCategoriesAreEnforcedPerRole(t *testing.T) {
	pol := Policy{Preset: External, Providers: []string{"x"}, Categories: CategoriesFor(RoleReviewer)}
	g := grantFor(pol, ext("x"))
	if r := Evaluate(req(pol, g, ext("x"), RoleReviewer)); !r.Allowed {
		t.Fatalf("reviewer refused within its categories: %s", r.Reason)
	}
	r := Evaluate(req(pol, g, ext("x"), RoleWorker))
	if r.Allowed || !strings.Contains(r.Reason, "raw_telemetry") {
		t.Fatalf("a worker (tool output) was allowed with derived categories only: %+v", r)
	}
}

func TestRetentionRequirementRefusesUnspecified(t *testing.T) {
	p := ext("x")
	p.Declarations.Retention = RetentionUnknown
	pol := Policy{Preset: External, Providers: []string{"x"}, Categories: all, RequireRetention: []Retention{RetentionZero, RetentionContractual}}
	r := Evaluate(req(pol, grantFor(pol, p), p, RoleLead))
	if r.Allowed || !strings.Contains(r.Reason, "Retention unspecified") {
		t.Fatalf("unspecified retention passed a retention requirement: %+v", r)
	}
}

func TestExpiredReviewDateRefuses(t *testing.T) {
	p := ext("x")
	p.Declarations.ReviewBy = "2026-12-01"
	pol := Policy{Preset: External, Providers: []string{"x"}, Categories: all}
	if r := Evaluate(req(pol, grantFor(pol, p), p, RoleLead)); r.Allowed {
		t.Fatal("a provider past its review date was allowed")
	}
}

func TestCeilingCapsEveryProject(t *testing.T) {
	pol := Policy{Preset: External, Providers: []string{"x"}, Categories: all}
	r := req(pol, grantFor(pol, ext("x")), ext("x"), RoleLead)
	r.Ceiling = Infrastructure
	if res := Evaluate(r); res.Allowed {
		t.Fatal("the deployment ceiling did not cap an authorized external provider")
	}
	legacy := req(Policy{}, nil, ext("x"), RoleLead)
	legacy.PackAllowsUnrestricted, legacy.Ceiling = true, LocalOnly
	if res := Evaluate(legacy); res.Allowed {
		t.Fatal("the deployment ceiling did not cap a legacy unrestricted project")
	}
}

func TestUnrestrictedOnlyForPacksWithoutAPolicy(t *testing.T) {
	r := req(Policy{}, nil, ext("x"), RoleLead)
	if Evaluate(r).Allowed {
		t.Fatal("an empty policy ran unrestricted in a pack that declares a data policy")
	}
	r.PackAllowsUnrestricted = true
	if !Evaluate(r).Allowed {
		t.Fatal("the legacy unrestricted mode refused an external profile")
	}
}

func TestDestinationMustMatchTheEndpoint(t *testing.T) {
	r := req(Policy{}, nil, ext("x"), RoleLead)
	r.PackAllowsUnrestricted = true
	r.Destination, _ = url.Parse("https://elsewhere.example.org/v1/chat/completions")
	if Evaluate(r).Allowed {
		t.Fatal("a request to another host passed under the profile's name")
	}
}

func TestLoopbackPeerCheck(t *testing.T) {
	if err := RequireLoopbackPeer(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1}); err != nil {
		t.Fatal(err)
	}
	if err := RequireLoopbackPeer(&net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 1}); err == nil {
		t.Fatal("a LAN peer passed as loopback")
	}
}

type countingRT struct{ n atomic.Int32 }

func (c *countingRT) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return &http.Response{StatusCode: 200, Body: http.NoBody, Request: r}, nil
}

// A denial sends nothing: the base transport is never reached.
func TestGuardSendsNothingWhenDenied(t *testing.T) {
	base := &countingRT{}
	var logged []Attempt
	g := &Guard{Base: base, Check: func(*http.Request) Result { return Result{Reason: "no"} }, Record: func(a Attempt) { logged = append(logged, a) }}
	r, _ := http.NewRequest("POST", "https://api.example.com/v1/chat/completions", strings.NewReader("{}"))
	_, err := Client(g).Do(r)
	var d *DeniedError
	if !errors.As(err, &d) {
		t.Fatalf("want a DeniedError, got %v", err)
	}
	if base.n.Load() != 0 {
		t.Fatalf("the base transport was called %d times after a denial", base.n.Load())
	}
	if len(logged) != 1 || logged[0].Outcome != OutcomeDenied || logged[0].Destination != "https://api.example.com" {
		t.Fatalf("activity record: %+v", logged)
	}
}

// A redirect is never followed, so it cannot move a request to a host the
// policy did not evaluate.
func TestGuardNeverFollowsRedirects(t *testing.T) {
	var reached atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Add(1) }))
	defer elsewhere.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/v1/chat/completions", http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	g := &Guard{Base: Transport(), Check: func(*http.Request) Result { return Result{Allowed: true} }}
	r, _ := http.NewRequest("POST", first.URL+"/v1/chat/completions", strings.NewReader("{}"))
	if _, err := Client(g).Do(r); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("redirect: %v", err)
	}
	if reached.Load() != 0 {
		t.Fatal("the redirect target received the request")
	}
}

// A proxy in the environment is ignored: it would carry the request through
// a host the policy never saw.
func TestTransportIgnoresEnvironmentProxy(t *testing.T) {
	if Transport().Proxy != nil {
		t.Fatal("the inference transport honours a proxy")
	}
}
