package engine

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/norma/tool"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/telemetry"
)

// The boundary a pack draws around what its agents can do. Every rule here is
// code the model cannot reach: the pack states lanes and read-only-ness as
// data, and these functions enforce them at each entry point.

// RequireLane refuses work in a lane the project's pack does not permit. It is
// called by every entry point that starts such work (thread creation, Send,
// plan drafting, execution, resume, execution threads), so the API inherits it.
func (e *Engine) RequireLane(ws config.Project, lane pack.Lane) error {
	p, err := e.Packs.Get(ws.Pack)
	if err != nil {
		return err
	}
	return p.LaneError(lane)
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// ThreadLane is the lane a thread kind runs in.
func ThreadLane(kind string) pack.Lane { return laneFor(kind) }

// readOnlyFilter removes, for a read-only pack, every available tool that can
// change the world, and returns the names it removed. A tool stays only when
// it reports itself read-only; an MCP tool must also be one the pack lists as
// a read tool, because an MCP server's read-only annotation is the server's
// claim, not something this process can check.
func readOnlyFilter(p *pack.Pack, ws config.Project, avail map[string]tool.CoreTool, harness map[string]bool) map[string]bool {
	refused := map[string]bool{}
	if !p.ReadOnly {
		return refused
	}
	reads := map[string]bool{}
	for _, n := range ws.ToolNames(p.Tools.Read) {
		reads[n] = true
	}
	for name, t := range avail {
		if harness[name] {
			continue
		}
		ro := t.IsReadOnly(json.RawMessage("{}"))
		if strings.HasPrefix(name, "mcp__") {
			ro = ro && reads[name]
		}
		if !ro {
			delete(avail, name)
			refused[name] = true
		}
	}
	return refused
}

// telemetryTools are the evidence tools for one agent, each agent with its
// own query budget for the run.
func (e *Engine) telemetryTools(rc runCtx, agent string) []tool.CoreTool {
	return telemetry.Tools(e.DB, telemetry.Scope{ProjectID: rc.ws.ID, Agent: agent}, &telemetry.Budget{Max: telemetry.DefaultQueryBudget})
}
