// Package inference decides whether a model request may carry project data to
// a provider. It owns the vocabulary (execution location, policy presets, data
// categories, retention declarations), the deterministic evaluation applied
// immediately before every dispatch, the guarded HTTP transport that applies
// it to each attempt, and the administration service that is the only writer
// of authorization decisions.
//
// It imports nothing from the rest of THESEUS, so config, store, engine and
// api can all depend on it without a cycle.
package inference

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// Location is where a profile's model is declared to execute. It is an
// operator declaration: nothing here establishes where a provider actually
// processes data. Local is additionally checked against the destination
// (loopback only), because that one claim is checkable.
type Location string

const (
	LocUnknown    Location = ""            // not declared: fails closed
	LocLocal      Location = "local"       // on the THESEUS host itself
	LocSelfHosted Location = "self_hosted" // operator-controlled, off this host
	LocExternal   Location = "external"    // a third party's service
)

// Locations lists the declarable values, unknown first.
var Locations = []Location{LocUnknown, LocLocal, LocSelfHosted, LocExternal}

// LocationLabel is the operator-facing name of a location.
func LocationLabel(l Location) string {
	switch l {
	case LocLocal:
		return "Local device"
	case LocSelfHosted:
		return "Self-hosted"
	case LocExternal:
		return "External provider"
	}
	return "Unknown (not declared)"
}

// Preset is a project's inference policy. The order is the order of
// permissiveness; Unrestricted exists only for projects whose pack declares
// no data policy (the reverse-engineering pack) and is never granted.
type Preset string

const (
	Unrestricted   Preset = ""
	LocalOnly      Preset = "local_only"
	Infrastructure Preset = "approved_infrastructure"
	External       Preset = "approved_external"
)

// Presets lists the presets an operator can authorize, most restrictive first.
var Presets = []Preset{LocalOnly, Infrastructure, External}

func rank(p Preset) int {
	switch p {
	case LocalOnly:
		return 1
	case Infrastructure:
		return 2
	case External:
		return 3
	case Unrestricted:
		return 4
	}
	return 0 // an unknown value ranks below everything: nothing is permitted
}

// ValidPreset reports whether p is one of the values a project may request.
func ValidPreset(p Preset) bool { return p == Unrestricted || rank(p) > 0 }

// PresetLabel is the operator-facing name of a preset.
func PresetLabel(p Preset) string {
	switch p {
	case LocalOnly:
		return "Local only"
	case Infrastructure:
		return "Approved infrastructure"
	case External:
		return "Approved external providers"
	case Unrestricted:
		return "Unrestricted (legacy)"
	}
	return string(p)
}

// Category is a kind of information an inference request may contain.
type Category string

// CategoryInfo describes one category for the operator.
type CategoryInfo struct {
	ID          Category `json:"id"`
	Label       string   `json:"label"`
	Description string   `json:"description"`
}

// Categories is the full list, in display order.
var Categories = []CategoryInfo{
	{"raw_telemetry", "Raw telemetry", "Records as received from collectors and imports, before normalization."},
	{"evidence_records", "Original evidence records", "Stored evidence records returned whole by evidence tools."},
	{"normalized_evidence", "Normalized evidence", "Parsed fields of evidence records: times, processes, command lines, paths."},
	{"evidence_excerpts", "Evidence excerpts", "Verbatim fragments of evidence quoted in claims and proofs."},
	{"findings", "Investigation findings", "Claims, findings and their assessments."},
	{"derived_summaries", "Derived summaries", "Summaries, plans and answers written by agents. Derived content is not sanitized: it can restate anything above."},
	{"conversation_history", "Conversation and thread history", "Earlier turns of the thread, including compacted summaries of them."},
	{"operator_instructions", "Instructions and annotations", "What the operator typed: messages, goals, objectives, notes."},
	{"host_network_identifiers", "Host and network identifiers", "Host names, IP addresses, ports, domains."},
	{"identity_information", "User and identity information", "Account names, user identifiers, logon details."},
	{"artifact_contents", "Artifact contents", "Text of attached artifacts and analysed binaries."},
	{"tool_results", "Tool results", "Output of every tool the agent called."},
	{"knowledge_base", "Knowledge-base content", "Questions, claims, coverage and conflicts already recorded."},
	{"reports", "Investigation reports", "Assembled reports and their sections."},
}

// AllCategories is every category id.
func AllCategories() []Category {
	out := make([]Category, len(Categories))
	for i, c := range Categories {
		out[i] = c.ID
	}
	return out
}

// ValidCategory reports whether c is a known category.
func ValidCategory(c Category) bool {
	for _, x := range Categories {
		if x.ID == c {
			return true
		}
	}
	return false
}

// derivedOnly is what a role that never sees tool output can still carry: it
// reads the knowledge base, whose quotes are verbatim evidence and whose
// claims name hosts and accounts. Nothing here is sanitized.
var derivedOnly = []Category{
	"evidence_excerpts", "findings", "derived_summaries", "operator_instructions",
	"host_network_identifiers", "identity_information", "knowledge_base",
}

// Role names the kind of request, for classification and the activity log.
type Role string

const (
	RoleLead     Role = "lead"
	RoleWorker   Role = "worker"
	RoleChat     Role = "chat"
	RoleReviewer Role = "reviewer"
	RolePlanner  Role = "planner"
	RoleVector   Role = "vector_planner"
	RoleProbe    Role = "probe"
)

// CategoriesFor is what a request in this role may contain. THESEUS does not
// inspect request contents, so this is a conservative upper bound by role:
// any role that sees tool output may carry every category. Only the probe,
// which sends a fixed synthetic prompt, carries none.
func CategoriesFor(r Role) []Category {
	switch r {
	case RoleProbe:
		return nil
	case RoleReviewer, RolePlanner, RoleVector:
		return slices.Clone(derivedOnly)
	}
	return AllCategories()
}

// Retention is the operator's declaration of how a provider keeps data.
type Retention string

const (
	RetentionUnknown     Retention = ""
	RetentionZero        Retention = "zero"
	RetentionLimited     Retention = "limited"
	RetentionStandard    Retention = "standard"
	RetentionContractual Retention = "contractual"
)

// Retentions lists the declarable values.
var Retentions = []Retention{RetentionUnknown, RetentionZero, RetentionLimited, RetentionStandard, RetentionContractual}

// Declarations are what an operator states about a provider. None of them is
// verified by THESEUS, and every label says so.
type Declarations struct {
	Retention     Retention `json:"retention,omitempty"`
	RetentionDays int       `json:"retention_days,omitempty"`
	TrainingUse   string    `json:"training_use,omitempty"` // "" | "no" | "yes"
	Region        string    `json:"region,omitempty"`
	ApprovalRef   string    `json:"approval_ref,omitempty"`
	Account       string    `json:"account,omitempty"`
	Notes         string    `json:"notes,omitempty"`
	ReviewBy      string    `json:"review_by,omitempty"` // YYYY-MM-DD; after it, the provider is refused
}

// RetentionLabel never claims more than the operator declared.
func RetentionLabel(d Declarations) string {
	switch d.Retention {
	case RetentionZero:
		return "Zero retention — operator declared"
	case RetentionLimited:
		if d.RetentionDays > 0 {
			return fmt.Sprintf("Limited retention (%d days) — operator declared", d.RetentionDays)
		}
		return "Limited retention — operator declared"
	case RetentionStandard:
		return "Standard provider retention — operator declared"
	case RetentionContractual:
		return "Contractual approval — operator declared"
	}
	return "Retention unspecified"
}

// RegionLabel names the processing location, or says it is unspecified.
func RegionLabel(d Declarations) string {
	if strings.TrimSpace(d.Region) == "" {
		return "Processing location unspecified"
	}
	return "Processing in " + d.Region + " — operator declared"
}

// Provider is one profile as authorization sees it: identity, destination
// and declarations. It never holds a key or a header.
type Provider struct {
	Profile      string       `json:"profile"`
	Model        string       `json:"model"`
	Endpoint     string       `json:"endpoint"` // the resolved base URL, trailing slash trimmed
	Location     Location     `json:"location"`
	Declarations Declarations `json:"declarations"`
}

// Policy is a project's inference policy: requested (config) or granted
// (a decision record).
type Policy struct {
	Preset     Preset     `json:"preset"`
	Providers  []string   `json:"providers,omitempty"`  // profile names approved off this host
	Categories []Category `json:"categories,omitempty"` // permitted off this host
	// RequireRetention, when non-empty, admits only providers declaring one
	// of these retention classes. Unspecified retention never qualifies.
	RequireRetention []Retention `json:"require_retention,omitempty"`
}

// Grant is the authorization in force: the policy of the latest decision and
// the providers exactly as they were when it was authorized.
type Grant struct {
	DecisionID string     `json:"decision_id"`
	Revision   int64      `json:"revision"`
	Policy     Policy     `json:"policy"`
	Providers  []Provider `json:"providers"`
	At         int64      `json:"at"`
}

// Request is everything one authorization question depends on.
type Request struct {
	Ceiling                Preset // deployment maximum; "" = none
	PackAllowsUnrestricted bool
	Requested              Policy
	Grant                  *Grant // nil: nothing authorized beyond local devices
	Provider               Provider
	Role                   Role
	Categories             []Category
	Destination            *url.URL // the actual request URL; nil for a preflight
	Now                    time.Time
}

// Effective is the policy actually in force: the most restrictive of the
// request, the grant and the deployment ceiling.
type Effective struct {
	Preset           Preset      `json:"preset"`
	Providers        []string    `json:"providers"`
	Categories       []Category  `json:"categories"`
	AllowedRetention []Retention `json:"allowed_retention,omitempty"` // nil = no requirement
	RetentionFixed   bool        `json:"-"`                           // a requirement exists (possibly empty)
	Revision         int64       `json:"revision"`
	Pending          bool        `json:"pending"` // the request asks for more than is authorized
}

// Result is one decision. Reason is set whenever Allowed is false.
type Result struct {
	Allowed         bool
	Reason          string
	Effective       Effective
	RequireLoopback bool // the destination must be a loopback address
}

// EffectivePolicy combines the request, the grant and the ceiling. Nothing a
// config edit can do raises it: an expansion needs a grant, and only the
// administration service writes grants.
func EffectivePolicy(r Request) Effective {
	req := r.Requested
	if req.Preset == Unrestricted && !r.PackAllowsUnrestricted {
		req.Preset = LocalOnly // a pack with a data policy never runs unrestricted
	}
	if req.Preset == Unrestricted {
		eff := Effective{Preset: Unrestricted}
		if r.Ceiling != "" {
			eff.Preset = r.Ceiling
		}
		if r.Grant != nil {
			eff.Revision = r.Grant.Revision
		}
		return eff
	}
	granted := Policy{Preset: LocalOnly}
	var rev int64
	if r.Grant != nil {
		granted, rev = r.Grant.Policy, r.Grant.Revision
	}
	eff := Effective{Preset: minPreset(req.Preset, granted.Preset), Revision: rev}
	if r.Ceiling != "" {
		eff.Preset = minPreset(eff.Preset, r.Ceiling)
	}
	eff.Providers = intersect(req.Providers, granted.Providers)
	eff.Categories = intersect(req.Categories, granted.Categories)
	eff.AllowedRetention, eff.RetentionFixed = retentionAllowed(req.RequireRetention, granted.RequireRetention)
	eff.Pending = rank(req.Preset) > rank(granted.Preset) ||
		len(diff(req.Providers, granted.Providers)) > 0 ||
		len(diff(req.Categories, granted.Categories)) > 0 ||
		retentionRelaxed(granted.RequireRetention, req.RequireRetention)
	return eff
}

// Evaluate answers one request. It is pure: the same inputs give the same
// answer, which is what lets it run before every attempt and in tests alike.
func Evaluate(r Request) Result {
	eff := EffectivePolicy(r)
	res := Result{Effective: eff}
	deny := func(format string, a ...any) Result {
		res.Allowed, res.Reason = false, fmt.Sprintf(format, a...)
		return res
	}
	p := r.Provider
	if p.Endpoint == "" {
		return deny("profile %q has no endpoint", p.Profile)
	}
	ep, err := url.Parse(p.Endpoint)
	if err != nil || ep.Host == "" {
		return deny("profile %q has an endpoint that is not a URL", p.Profile)
	}
	if r.Destination != nil && !sameOrigin(r.Destination, ep) {
		return deny("request to %s does not match profile %q's endpoint %s", origin(r.Destination), p.Profile, origin(ep))
	}
	if eff.Preset == Unrestricted {
		res.Allowed = true
		return res
	}
	switch p.Location {
	case LocLocal:
		if !LoopbackHost(ep.Hostname()) {
			return deny("profile %q is declared local, but %s is not a loopback address; declare it self-hosted and authorize it", p.Profile, ep.Hostname())
		}
		res.Allowed, res.RequireLoopback = true, true
		return res
	case LocSelfHosted:
		if rank(eff.Preset) < rank(Infrastructure) {
			return deny("profile %q is self-hosted and the project's effective policy is %s; network inference needs an authorization", p.Profile, PresetLabel(eff.Preset))
		}
	case LocExternal:
		if rank(eff.Preset) < rank(External) {
			return deny("profile %q is an external provider and the project's effective policy is %s; external inference needs an authorization", p.Profile, PresetLabel(eff.Preset))
		}
	default:
		return deny("profile %q has no declared execution location; an unknown location is refused", p.Profile)
	}
	if !slices.Contains(eff.Providers, p.Profile) {
		return deny("profile %q is not an authorized provider for this project", p.Profile)
	}
	var snap *Provider
	for i := range r.Grant.Providers {
		if r.Grant.Providers[i].Profile == p.Profile {
			snap = &r.Grant.Providers[i]
		}
	}
	if snap == nil {
		return deny("profile %q has no record in authorization %s", p.Profile, r.Grant.DecisionID)
	}
	if ch := Changes(*snap, p); len(ch) > 0 {
		return deny("profile %q changed since authorization %s (%s); authorize it again", p.Profile, r.Grant.DecisionID, strings.Join(ch, ", "))
	}
	if missing := diff(r.Categories, eff.Categories); len(missing) > 0 {
		return deny("a %s request may contain %s, which this project does not permit off this host", r.Role, strings.Join(catStrings(missing), ", "))
	}
	if eff.RetentionFixed && !slices.Contains(eff.AllowedRetention, p.Declarations.Retention) {
		return deny("profile %q declares %s; the policy requires a declared retention of %s", p.Profile, RetentionLabel(p.Declarations), retentionList(eff.AllowedRetention))
	}
	if d := p.Declarations.ReviewBy; d != "" {
		t, err := time.Parse("2006-01-02", d)
		if err != nil {
			return deny("profile %q has a review date that is not YYYY-MM-DD", p.Profile)
		}
		if !r.Now.Before(t.AddDate(0, 0, 1)) {
			return deny("profile %q's approval was due for review on %s", p.Profile, d)
		}
	}
	res.Allowed = true
	return res
}

// Changes lists what differs between an authorized provider and its current
// profile. Any difference needs a new authorization: an endpoint, a model, a
// location or a declaration is exactly what the operator agreed to.
func Changes(was, now Provider) []string {
	var out []string
	if was.Endpoint != now.Endpoint {
		out = append(out, "endpoint")
	}
	if was.Model != now.Model {
		out = append(out, "model")
	}
	if was.Location != now.Location {
		out = append(out, "execution location")
	}
	if was.Declarations != now.Declarations {
		out = append(out, "retention or compliance declarations")
	}
	return out
}

// LoopbackHost reports whether a host names this machine: "localhost" or a
// loopback IP literal. Other names are not trusted to resolve locally.
func LoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func origin(u *url.URL) string { return u.Scheme + "://" + u.Host }

// Origin is the scheme and host of a URL string, for logs: no path, no query.
func Origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return origin(u)
}

func minPreset(a, b Preset) Preset {
	if rank(a) <= rank(b) {
		return a
	}
	return b
}

func intersect[T comparable](a, b []T) []T {
	out := []T{}
	for _, x := range a {
		if slices.Contains(b, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func diff[T comparable](a, b []T) []T {
	var out []T
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// retentionAllowed combines two requirements. No requirement on either side
// is no constraint; two requirements admit only what both admit.
func retentionAllowed(a, b []Retention) ([]Retention, bool) {
	switch {
	case len(a) == 0 && len(b) == 0:
		return nil, false
	case len(a) == 0:
		return slices.Clone(b), true
	case len(b) == 0:
		return slices.Clone(a), true
	}
	return intersect(a, b), true
}

// retentionRelaxed reports whether moving from requirement was to now admits
// a retention class that was not admitted.
func retentionRelaxed(was, now []Retention) bool {
	if len(was) == 0 {
		return false
	}
	return len(now) == 0 || len(diff(now, was)) > 0
}

func catStrings(cs []Category) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = string(c)
	}
	sort.Strings(out)
	return out
}

func retentionList(rs []Retention) string {
	if len(rs) == 0 {
		return "(none admitted)"
	}
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = string(r)
	}
	return strings.Join(out, " or ")
}
