package api

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/redrix-dev/theseus/internal/inference"
)

// Inference authorization routes. Every mutation goes through the engine's
// policy service as the local operator (there is no login yet; the record
// says "unauthenticated_local_operator" rather than inventing an admin).
// The loopback-only guard on the whole API still applies.

func (s *Server) inferenceStatus(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.project(w, r)
	if !ok {
		return
	}
	st, err := s.E.InferenceStatus(ws)
	if err != nil {
		fail(w, 500, err)
		return
	}
	decisions, err := s.E.DB.Decisions(ws.ID, 50)
	if err != nil {
		fail(w, 500, err)
		return
	}
	app := s.E.Cfg.Get()
	providers := []map[string]any{}
	for _, p := range app.Profiles {
		pv, err := app.InferenceProvider(p)
		if err != nil {
			continue
		}
		providers = append(providers, map[string]any{
			"provider":        pv,
			"location_label":  inference.LocationLabel(pv.Location),
			"retention_label": inference.RetentionLabel(pv.Declarations),
			"region_label":    inference.RegionLabel(pv.Declarations),
		})
	}
	writeJSON(w, map[string]any{
		"status":     st,
		"decisions":  decisions,
		"providers":  providers,
		"categories": inference.Categories,
		"presets":    inference.Presets,
		"warnings":   []inference.Warning{inference.ExternalWarning, inference.NetworkWarning},
	})
}

// inferencePreview says what authorizing a policy would need, without
// recording anything: the providers as they stand and the warning to read.
func (s *Server) inferencePreview(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.project(w, r)
	if !ok {
		return
	}
	var in struct {
		Policy inference.Policy `json:"policy"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	provs, warn, err := s.E.PolicyService().Preview(ws.ID, in.Policy)
	if err != nil {
		fail(w, 400, err)
		return
	}
	if provs == nil {
		provs = []inference.Provider{}
	}
	writeJSON(w, map[string]any{"providers": provs, "warning": warn})
}

func (s *Server) inferenceAuthorize(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.project(w, r)
	if !ok {
		return
	}
	var in inference.Change
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	d, err := s.E.PolicyService().Authorize(ws.ID, in, inference.LocalOperator("ui"))
	if err != nil {
		// A refused attempt is still recorded; say which record.
		body := map[string]any{"error": err.Error()}
		if d != nil {
			body["decision"] = d
		}
		writeJSONStatus(w, 400, body)
		return
	}
	writeJSON(w, map[string]any{"decision": d})
}

func (s *Server) inferenceRevoke(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.project(w, r)
	if !ok {
		return
	}
	var in struct {
		Justification string `json:"justification"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	d, err := s.E.PolicyService().Revoke(ws.ID, in.Justification, inference.LocalOperator("ui"))
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, map[string]any{"decision": d})
}

func (s *Server) inferenceActivity(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.project(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.E.DB.Dispatches(ws.ID, limit)
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, map[string]any{"dispatches": rows})
}

// inferenceLabels is the compact indicator every project carries in
// /api/state, so the UI can show the effective policy on every page.
func (s *Server) inferenceLabels() map[string]any {
	out := map[string]any{}
	for _, ws := range s.E.Cfg.Get().Projects {
		st, err := s.E.InferenceStatus(ws)
		if err != nil {
			out[ws.ID] = map[string]string{"label": "Inference blocked by policy", "tone": "blocked", "error": err.Error()}
			continue
		}
		blocked := []string{}
		for _, r := range st.Roles {
			if !r.Allowed {
				blocked = append(blocked, fmt.Sprintf("%s (%s): %s", r.Role, r.Profile, r.Reason))
			}
		}
		out[ws.ID] = map[string]any{"label": st.Label, "tone": st.Tone, "disclosure": st.Disclosure, "preset": st.Effective.Preset, "pending": st.Effective.Pending, "blocked": blocked}
	}
	return out
}
