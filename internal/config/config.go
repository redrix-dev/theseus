// Package config holds everything the operator can tune: model profiles,
// projects (a folder, MCP servers, roles) and per-role budgets.
//
// It is stored as one JSON file in the app data directory, never in the
// project folder, because profiles carry API keys.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/pack"
)

// Profile is one model endpoint.
type Profile struct {
	Name         string `json:"name"`
	Format       string `json:"format"` // "openai" | "anthropic" | "openai-responses"
	BaseURL      string `json:"base_url"`
	APIKey       string `json:"api_key,omitempty"`
	Model        string `json:"model"`
	ConnectionID string `json:"connection_id,omitempty"`

	Temperature     *float64 `json:"temperature,omitempty"`
	MaxTokens       int      `json:"max_tokens,omitempty"`       // output cap per call (0 = provider default)
	MaxTokensField  string   `json:"max_tokens_field,omitempty"` // "" | "max_completion_tokens"
	ContextWindow   int      `json:"context_window,omitempty"`   // drives auto-compaction (0 = 128000)
	ReasoningEffort string   `json:"reasoning_effort,omitempty"` // "" | low | medium | high
	Thinking        string   `json:"thinking,omitempty"`         // "" | enabled | disabled
	MaxRetries      int      `json:"max_retries,omitempty"`

	// NonStreaming sends one request per turn instead of a token stream. Some
	// gateways stream tool calls badly and behave when asked for whole replies.
	NonStreaming bool `json:"non_streaming,omitempty"`
	// RecoverTextCalls turns tool calls the model wrote as text
	// (<tool_call>…, <function=…>) into real calls. Default on.
	RecoverTextCalls *bool `json:"recover_text_calls,omitempty"`

	// Headers are sent on every request to this endpoint.
	Headers map[string]string `json:"headers,omitempty"`
	// SessionHeader names a header that carries a stable id per agent session
	// (the thread for the lead, the thread plus worker label for a worker).
	// OpenCode Go refuses clients without one: "x-opencode-session".
	SessionHeader string `json:"session_header,omitempty"`

	// Prices in USD per million tokens; feed the cost meter and budget cap.
	InputPrice  float64 `json:"input_price,omitempty"`
	OutputPrice float64 `json:"output_price,omitempty"`
	// CacheReadPrice is USD per million CACHE-READ tokens. Providers price
	// cached input far below fresh input (OpenCode Go measures ~$0.26/M
	// against $1.40/M fresh); the recorder charges cache reads at this rate
	// when set, and at full input price when 0.
	CacheReadPrice float64 `json:"cache_read_price,omitempty"`

	// Locality is the operator's declaration of where this profile's model
	// executes (inference.Location): "local" (on this THESEUS host; the
	// endpoint must be loopback), "self_hosted" (operator-controlled, off this
	// host), "external" (a third party), or unset (unknown, which every policy
	// but the legacy unrestricted one refuses). It is never inferred from a
	// model name, provider name or API format.
	Locality string `json:"locality,omitempty"`
	// Declarations are the operator's statements about retention and
	// compliance. THESEUS shows them as declarations and verifies none.
	Declarations inference.Declarations `json:"declarations"`
}

// InferenceProvider is the profile as inference authorization sees it, with
// the endpoint resolved through its connection and no secrets.
func (a App) InferenceProvider(p Profile) (inference.Provider, error) {
	r, err := a.ResolveProfile(p)
	if err != nil {
		return inference.Provider{}, err
	}
	return inference.Provider{
		Profile: p.Name, Model: r.Model, Endpoint: strings.TrimRight(r.BaseURL, "/"),
		Location: inference.Location(p.Locality), Declarations: p.Declarations,
	}, nil
}

// InferenceRequest is the part of a project's requested inference policy
// beyond the preset (Project.DataPolicy). Writing it here requests; only a
// recorded decision authorizes (internal/inference).
type InferenceRequest struct {
	Providers        []string              `json:"providers,omitempty"`
	Categories       []inference.Category  `json:"categories,omitempty"`
	RequireRetention []inference.Retention `json:"require_retention,omitempty"`
}

// RequestedInference is the project's requested policy.
func (w Project) RequestedInference() inference.Policy {
	return inference.Policy{
		Preset: inference.Preset(w.DataPolicy), Providers: w.Inference.Providers,
		Categories: w.Inference.Categories, RequireRetention: w.Inference.RequireRetention,
	}
}

// Recover reports whether text-call recovery is on (default true).
func (p Profile) Recover() bool { return p.RecoverTextCalls == nil || *p.RecoverTextCalls }

// Window returns the context window with its default.
func (p Profile) Window() int {
	if p.ContextWindow > 0 {
		return p.ContextWindow
	}
	return 128000
}

// MCPServer is one remote MCP endpoint (Streamable HTTP).
type MCPServer struct {
	Name    string            `json:"name"` // short; tools surface as mcp__<name>__<tool>
	URL     string            `json:"url"`  // e.g. http://127.0.0.1:8080/mcp
	Headers map[string]string `json:"headers,omitempty"`
	Enabled bool              `json:"enabled"`
}

// Role is how one kind of agent runs.
type Role struct {
	Profile string `json:"profile"`
	// Prompt is the editable part of the system prompt. The methodology block
	// (claim confidence and the proof rule) is code-owned and appended after it.
	Prompt string `json:"prompt"`
	// Tools is the allowlist: exact tool names. Nothing outside it is sent.
	Tools          []string `json:"tools"`
	MaxTurns       int      `json:"max_turns"`
	MaxDurationSec int      `json:"max_duration_sec,omitempty"`
	MaxToolOutput  int      `json:"max_tool_output_chars,omitempty"` // per tool result (0 = 20000)
}

// Project is a folder, the agents that work on it, and the domain pack its
// vocabulary comes from.
type Project struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ProjectDir string `json:"project_dir"`
	// Goal is the operator's standing intent for this project: what the work
	// is for. The lead and the planner see it on every run. It is not a
	// checkable question, which is what store.Question holds.
	Goal string `json:"goal,omitempty"`
	// Condition is the environment the questions are asked under: the build,
	// configuration or deployment this work applies to. Captured onto every
	// question at open time; a proof made under one condition is not read as
	// holding under another.
	Condition string `json:"condition,omitempty"`
	// Pack selects the domain pack: the vocabulary this project works in.
	// Empty means the registry's default.
	Pack   string      `json:"pack,omitempty"`
	MCP    []MCPServer `json:"mcp"`
	Lead   Role        `json:"lead"`
	Worker Role        `json:"worker"`

	MaxWorkers int `json:"max_workers"` // parallel workers the lead may run (0 = no delegation)
	// FolderWrite lets agents write into the project folder (reports, notes).
	FolderWrite bool `json:"folder_write"`
	// MicroWorkers adapts the worker role for small-context models
	// (on-device ~8k windows): the worker allowlist is intersected with a
	// surgical tool set, a one-read discipline is appended to the worker
	// prompt, and worker turns are capped at 4. The measured problem
	// (2026-11-22): a worker's birth prompt costs ~4.6k tokens of the
	// 8,192-token window before any reading starts, and multi-read turns
	// overflow the window before compaction can act (AutoCompact preserves
	// the recent tail; young conversations are all tail).
	MicroWorkers *bool `json:"micro_workers,omitempty"`
	// PlannerMode splits the lead into planner + main agent (ARTEX's
	// roles): a bounded fresh-context planner opens questions and authors
	// single-read worker intents per round; the engine executes them; the
	// main agent proves and reports from a small context. Off (nil) keeps
	// the fused lead.
	PlannerMode *bool `json:"planner_mode,omitempty"`
	// DynamicScope is the standing authorization declaration every dynamic
	// plan must echo verbatim. Operator-edited; the default records the
	// operator's own policy. Plans that do not carry this scope are
	// refused at approval, and the vector planner is instructed to refuse
	// to draft outside it.
	DynamicScope string `json:"dynamic_scope,omitempty"`
	// DynamicRole is how chat-first threads run (kind dynamic and
	// execution): a profile-configurable model with a FIXED tool assembly —
	// the KB trio plus run_step (and plan_emit on an execution thread) —
	// never the project allowlist. Loose medium, hard artifact: the chat
	// can wander; only receipt-verified claims and linted plans touch the
	// world.
	DynamicRole Role `json:"dynamic_role"` // BudgetUSD caps the cost of one run (a user message and everything it
	// triggers). 0 = no cap. Needs profile prices to mean anything.
	BudgetUSD float64 `json:"budget_usd"`
	// RepeatFailLimit blocks a tool call that already failed this many times
	// with identical arguments (0 = 2).
	RepeatFailLimit int `json:"repeat_fail_limit"`
	// FrameUntrusted wraps every tool result in nonce-tagged data markers so
	// text inside the binary cannot pose as instructions. Default on.
	FrameUntrusted *bool `json:"frame_untrusted,omitempty"`
	// ReviewProofs has an independent reviewer call confirm the cited claims
	// fully answer a question before kb_prove_question closes it. Default on.
	ReviewProofs *bool `json:"review_proofs,omitempty"`
	// DataPolicy is the requested inference policy preset (inference.Preset):
	// local_only, approved_infrastructure, approved_external, or empty (the
	// legacy unrestricted mode, honoured only for packs without a data
	// policy). A request is not an authorization: the effective policy is the
	// lesser of this and the latest recorded decision, so editing it can only
	// tighten. Pre-2026-12-10 configs hold "" or "local_only" and keep their
	// meaning.
	DataPolicy string `json:"data_policy,omitempty"`
	// Inference is the rest of the requested policy: providers, categories,
	// retention requirement.
	Inference InferenceRequest `json:"inference"`
}

// Review reports whether proof review is on (default true).
func (w Project) Review() bool { return w.ReviewProofs == nil || *w.ReviewProofs }

// Frame reports whether untrusted-output framing is on (default true).
func (w Project) Frame() bool { return w.FrameUntrusted == nil || *w.FrameUntrusted }

// Micro reports whether workers run in single-read mode for small-context
// models. Nil (unset) is off: existing projects keep full workers.
func (w Project) Micro() bool { return w.MicroWorkers != nil && *w.MicroWorkers }

// Planner reports whether runs use the planner split instead of the fused
// lead. Nil (unset) keeps the fused lead.
func (w Project) Planner() bool { return w.PlannerMode != nil && *w.PlannerMode }

// FailLimit returns RepeatFailLimit with its default.
func (w Project) FailLimit() int {
	if w.RepeatFailLimit > 0 {
		return w.RepeatFailLimit
	}
	return 2
}

// Connection supplies a shared endpoint and credential to model profiles.
type Connection struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	BaseURL string `json:"base_url"`
	APIKey  string `json:"api_key,omitempty"`
}

// App is the whole config file.
type App struct {
	Profiles    []Profile    `json:"profiles"`
	Connections []Connection `json:"connections,omitempty"`
	Projects    []Project    `json:"projects"`
}

// Store loads and saves App atomically.
type Store struct {
	mu   sync.Mutex
	path string
	app  App
}

// Open reads path, or starts empty when it does not exist.
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	// "workspaces" was the key before the rename. It is read once and dropped
	// on the next write, so a config file from an earlier build keeps its
	// projects rather than appearing empty.
	var raw struct {
		App
		Legacy []Project `json:"workspaces"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	s.app = raw.App
	if len(s.app.Projects) == 0 {
		s.app.Projects = raw.Legacy
	}
	if s.app.Projects == nil {
		s.app.Projects = []Project{}
	}
	return s, nil
}

// Get returns a deep copy of the config.
func (s *Store) Get() App {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clone(s.app)
}

// Update applies fn to a copy and saves it; fn's error aborts the save.
func (s *Store) Update(fn func(*App) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := clone(s.app)
	if err := fn(&next); err != nil {
		return err
	}
	if err := validate(next); err != nil {
		return err
	}
	if err := writeAtomic(s.path, next); err != nil {
		return err
	}
	s.app = next
	return nil
}

func clone(a App) App {
	b, _ := json.Marshal(a)
	var out App
	_ = json.Unmarshal(b, &out)
	return out
}

func writeAtomic(path string, a App) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func validate(a App) error {
	connections := map[string]bool{}
	for _, c := range a.Connections {
		if c.ID == "" || connections[c.ID] || strings.TrimSpace(c.Name) == "" {
			return errors.New("provider connections need a name and a unique ID")
		}
		u, err := url.Parse(c.BaseURL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("connection %q needs an HTTP(S) base URL without credentials, query, or fragment", c.Name)
		}
		connections[c.ID] = true
	}
	seen := map[string]bool{}
	for _, p := range a.Profiles {
		if strings.TrimSpace(p.Name) == "" {
			return errors.New("profile name is required")
		}
		if seen[p.Name] {
			return fmt.Errorf("duplicate profile %q", p.Name)
		}
		seen[p.Name] = true
		if p.ConnectionID != "" && !connections[p.ConnectionID] {
			return fmt.Errorf("profile %q references a missing provider connection", p.Name)
		}
		switch p.Format {
		case "openai", "anthropic", "openai-responses":
		default:
			return fmt.Errorf("profile %q: format must be openai, anthropic or openai-responses", p.Name)
		}
		if !slices.Contains(inference.Locations, inference.Location(p.Locality)) {
			return fmt.Errorf("profile %q: locality must be local, self_hosted, external or empty (unknown)", p.Name)
		}
		if !slices.Contains(inference.Retentions, p.Declarations.Retention) {
			return fmt.Errorf("profile %q: retention must be zero, limited, standard, contractual or empty", p.Name)
		}
		if t := p.Declarations.TrainingUse; t != "" && t != "no" && t != "yes" {
			return fmt.Errorf("profile %q: training_use must be no, yes or empty", p.Name)
		}
	}
	for _, w := range a.Projects {
		if !inference.ValidPreset(inference.Preset(w.DataPolicy)) {
			return fmt.Errorf("project %q: data_policy must be local_only, approved_infrastructure, approved_external or empty", w.Name)
		}
		for _, m := range w.MCP {
			if !validName(m.Name) {
				return fmt.Errorf("project %q: MCP name %q must be letters, digits, '-' or '_'", w.Name, m.Name)
			}
		}
	}
	return nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func validName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// Profile finds a profile by name.
func (a App) Profile(name string) (Profile, bool) {
	for _, p := range a.Profiles {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// ResolveProfile takes the endpoint and key from the connection together.
func (a App) ResolveProfile(p Profile) (Profile, error) {
	if p.ConnectionID == "" {
		return p, nil
	}
	for _, c := range a.Connections {
		if c.ID == p.ConnectionID {
			p.BaseURL, p.APIKey = c.BaseURL, c.APIKey
			return p, nil
		}
	}
	return Profile{}, fmt.Errorf("profile %q references a missing provider connection", p.Name)
}

// Project finds a project by id.
func (a App) Project(id string) (Project, bool) {
	for _, w := range a.Projects {
		if w.ID == id {
			return w, true
		}
	}
	return Project{}, false
}

// NewID returns a short random id.
func NewID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// DefaultProject returns a project pre-filled from a domain pack.
func DefaultProject(p *pack.Pack, name, dir string) Project {
	w := Project{
		ID:              NewID(),
		Name:            name,
		ProjectDir:      dir,
		Pack:            p.ID,
		DataPolicy:      p.DataPolicy,
		MaxWorkers:      2,
		RepeatFailLimit: 2,
	}
	for _, s := range p.Servers {
		w.MCP = append(w.MCP, MCPServer{Name: s.Name, URL: s.URL, Enabled: !s.Disabled})
	}
	w.Lead = Role{
		Prompt:   p.Prompts.Lead,
		Tools:    w.ToolNames(p.Tools.Roles["lead"]),
		MaxTurns: 60,
	}
	w.Worker = Role{
		Prompt:   p.Prompts.Worker,
		Tools:    w.ToolNames(p.Tools.Roles["worker"]),
		MaxTurns: 25,
	}
	w.DynamicScope = p.Authorization
	w.DynamicRole = Role{Prompt: p.Prompts.Dynamic, MaxTurns: 30}
	return w
}

// ToolNames resolves a pack's tool declarations against this project's
// servers: "mcp__*__get_disassembly" becomes one concrete name per enabled
// server. A project stores concrete names, so the Tools view can tick boxes
// and an existing allowlist keeps meaning what it meant.
func (w Project) ToolNames(decls []string) []string {
	var servers []string
	for _, m := range w.MCP {
		if m.Enabled {
			servers = append(servers, m.Name)
		}
	}
	return pack.Expand(decls, servers)
}
