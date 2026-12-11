package engine

import (
	"fmt"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/inference"
)

// PolicyService is the inference policy administration service, wired to
// this engine's configuration and database. The API and the CLI use it; the
// engine never calls its mutating methods, and no agent tool reaches it.
func (e *Engine) PolicyService() *inference.Service {
	return &inference.Service{Store: e.DB, Env: policyEnv{e}}
}

type policyEnv struct{ e *Engine }

func (p policyEnv) Project(id string) (inference.ProjectView, error) {
	ws, ok := p.e.Cfg.Get().Project(id)
	if !ok {
		return inference.ProjectView{}, fmt.Errorf("project %s not found", id)
	}
	pk, err := p.e.Packs.Get(ws.Pack)
	if err != nil {
		return inference.ProjectView{}, err
	}
	return inference.ProjectView{ID: ws.ID, Name: ws.Name, Requested: ws.RequestedInference(), PackAllowsUnrestricted: pk.DataPolicy == ""}, nil
}

func (p policyEnv) Provider(name string) (inference.Provider, error) {
	app := p.e.Cfg.Get()
	prof, ok := app.Profile(name)
	if !ok {
		return inference.Provider{}, fmt.Errorf("no model profile %q", name)
	}
	return app.InferenceProvider(prof)
}

// SetRequested writes the requested policy. Only the service calls it, after
// the decision is recorded.
func (p policyEnv) SetRequested(id string, pol inference.Policy) error {
	return p.e.Cfg.Update(func(a *config.App) error {
		for i := range a.Projects {
			if a.Projects[i].ID == id {
				a.Projects[i].DataPolicy = string(pol.Preset)
				a.Projects[i].Inference = config.InferenceRequest{Providers: pol.Providers, Categories: pol.Categories, RequireRetention: pol.RequireRetention}
				return nil
			}
		}
		return fmt.Errorf("project %s not found", id)
	})
}
