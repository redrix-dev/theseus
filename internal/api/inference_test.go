package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/inference"
)

func withProfile(t *testing.T, s *Server, p config.Profile) {
	t.Helper()
	if err := s.E.Cfg.Update(func(a *config.App) error {
		a.Profiles = []config.Profile{p}
		for i := range a.Projects {
			a.Projects[i].Lead.Profile, a.Projects[i].Worker.Profile = p.Name, p.Name
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The authorization flow through the API: a settings save cannot change the
// policy, an expansion without the acknowledgment is refused and recorded,
// the acknowledged one is recorded and changes the effective label, and
// revocation needs no acknowledgment.
func TestInferenceAuthorizationAPI(t *testing.T) {
	s := secdefServer(t)
	withProfile(t, s, config.Profile{Name: "frontier", Format: "openai", BaseURL: "https://api.example.com/v1", APIKey: "sk-APIKEY-1", Model: "big",
		Locality: "external", Declarations: inference.Declarations{Retention: inference.RetentionZero, ApprovalRef: "DPA-7"}})

	// A settings save carrying a wider policy is ignored.
	ws, _ := s.E.Cfg.Get().Project("inc")
	ws.DataPolicy = "approved_external"
	ws.Inference = config.InferenceRequest{Providers: []string{"frontier"}, Categories: inference.AllCategories()}
	body, _ := json.Marshal(ws)
	if code, out := do(t, s, "PUT", "/api/projects/inc", string(body)); code != 200 {
		t.Fatalf("put: %d %s", code, out)
	}
	if got, _ := s.E.Cfg.Get().Project("inc"); got.DataPolicy != "local_only" || len(got.Inference.Providers) != 0 {
		t.Fatalf("a settings save changed the inference policy: %q %+v", got.DataPolicy, got.Inference)
	}

	cats, _ := json.Marshal(inference.CategoriesFor(inference.RoleReviewer))
	pol := `{"preset":"approved_external","providers":["frontier"],"categories":` + string(cats) + `}`
	code, out := do(t, s, "POST", "/api/projects/inc/inference/preview", `{"policy":`+pol+`}`)
	if code != 200 || !strings.Contains(out, `"version":"external-v1"`) {
		t.Fatalf("preview: %d %s", code, out)
	}
	code, out = do(t, s, "POST", "/api/projects/inc/inference/authorize", `{"policy":`+pol+`,"warning_version":"external-v1"}`)
	if code != 400 || !strings.Contains(out, `"kind":"rejected"`) {
		t.Fatalf("an authorization without acknowledgment: %d %s", code, out)
	}
	ack, _ := json.Marshal(inference.ExternalWarning.Acknowledgment)
	code, out = do(t, s, "POST", "/api/projects/inc/inference/authorize", `{"policy":`+pol+`,"warning_version":"external-v1","acknowledgment":`+string(ack)+`,"justification":"reviewer only"}`)
	if code != 200 || !strings.Contains(out, `"kind":"authorize"`) {
		t.Fatalf("authorize: %d %s", code, out)
	}
	_, out = do(t, s, "GET", "/api/projects/inc/inference", "")
	if strings.Contains(out, "sk-APIKEY") {
		t.Fatal("the inference status leaks an API key")
	}
	var st struct {
		Status struct {
			Label      string `json:"label"`
			Disclosure string `json:"disclosure"`
			Roles      []struct {
				Role    string `json:"role"`
				Allowed bool   `json:"allowed"`
			} `json:"roles"`
		} `json:"status"`
		Decisions []inference.Decision `json:"decisions"`
	}
	_ = json.Unmarshal([]byte(out), &st)
	if len(st.Decisions) != 2 || st.Decisions[0].Kind != "authorize" || st.Decisions[1].Kind != "rejected" {
		t.Fatalf("decision history: %+v", st.Decisions)
	}
	// Only derived categories were permitted: the lead (tool output) is
	// blocked, the reviewer is not, and the label says so.
	if st.Status.Label != "Inference blocked by policy" {
		t.Fatalf("label: %q", st.Status.Label)
	}
	for _, r := range st.Status.Roles {
		if (r.Role == "lead" && r.Allowed) || (r.Role == "reviewer" && !r.Allowed) {
			t.Fatalf("role verdicts: %+v", st.Status.Roles)
		}
	}
	if !strings.Contains(st.Status.Disclosure, "external model providers") {
		t.Fatalf("disclosure: %q", st.Status.Disclosure)
	}
	_, out = do(t, s, "GET", "/api/state", "")
	if !strings.Contains(out, `"Inference blocked by policy"`) {
		t.Fatalf("state has no inference label: %s", out[:min(len(out), 300)])
	}

	code, out = do(t, s, "POST", "/api/projects/inc/inference/revoke", `{"justification":"engagement closed"}`)
	if code != 200 || !strings.Contains(out, `"kind":"revoke"`) {
		t.Fatalf("revoke: %d %s", code, out)
	}
	if got, _ := s.E.Cfg.Get().Project("inc"); got.DataPolicy != "local_only" {
		t.Fatalf("after revoke: %q", got.DataPolicy)
	}
}
