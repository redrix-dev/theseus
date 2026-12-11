package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/redrix-dev/theseus/internal/store"
)

// RecordProvider saves every model call, request and response, with tokens,
// cost and timing. It also enforces the run's dollar budget: once the run has
// spent BudgetUSD, further calls fail before they are sent.
type RecordProvider struct {
	Inner llm.Provider
	DB    *store.DB
	Meta  store.Call // project/thread/run/agent/profile/model; copied per call

	InputPrice, OutputPrice float64 // USD per million tokens
	CacheReadPrice          float64 // USD per million cache-read tokens (0 = charge as input)
	BudgetUSD               float64
	// OnCall fires after each call is saved.
	OnCall func(store.Call)
}

// ErrBudget is returned once the run's budget is spent.
var ErrBudget = fmt.Errorf("run budget reached")

// cost prices a usage record. InputTokens as reported by OpenAI-compatible
// APIs INCLUDES cached tokens, so cache reads are split out and charged at
// CacheReadPrice when it is set. Without the split, cache-heavy runs
// overstate cost by 2-3x (measured against OpenCode Go's own request logs:
// $4.82 recorded vs $2.14 billed on the same tokens, 84% of input cached).
func (p *RecordProvider) cost(u llm.Usage) float64 {
	in := float64(u.InputTokens - u.CacheReadTokens)
	if u.CacheReadTokens > u.InputTokens { // defensive: never negative
		in = 0
	}
	cachePrice := p.CacheReadPrice
	if cachePrice <= 0 {
		cachePrice = p.InputPrice
	}
	return (in*p.InputPrice + float64(u.CacheReadTokens)*cachePrice + float64(u.OutputTokens)*p.OutputPrice) / 1e6
}

func (p *RecordProvider) checkBudget() error {
	if p.BudgetUSD <= 0 {
		return nil
	}
	spent, err := p.DB.RunCost(p.Meta.RunID)
	if err != nil {
		return nil // never block a run on a bookkeeping error
	}
	if spent >= p.BudgetUSD {
		return fmt.Errorf("%w: spent $%.4f of $%.4f", ErrBudget, spent, p.BudgetUSD)
	}
	return nil
}

// recordedRequest is the request as saved: what the model was actually sent.
type recordedRequest struct {
	System      []string         `json:"system"`
	Tools       []llm.ToolSchema `json:"tools"`
	Messages    []llm.Message    `json:"messages"`
	MaxTokens   int              `json:"max_tokens,omitempty"`
	Temperature *float64         `json:"temperature,omitempty"`
}

func (p *RecordProvider) save(req llm.CompletionRequest, msg llm.Message, stop string, u llm.Usage, started time.Time, callErr error) {
	c := p.Meta
	reqJSON, _ := json.Marshal(recordedRequest{System: req.System, Tools: req.Tools, Messages: req.Messages, MaxTokens: req.MaxTokens, Temperature: req.Temperature})
	respJSON, _ := json.Marshal(map[string]any{"message": msg, "stop_reason": stop})
	c.Request, c.Response = reqJSON, respJSON
	c.InputTokens, c.OutputTokens, c.CacheReadTokens = u.InputTokens, u.OutputTokens, u.CacheReadTokens
	c.CostUSD = p.cost(u)
	c.DurationMS = time.Since(started).Milliseconds()
	for _, b := range msg.ToolUses() {
		if strings.HasPrefix(b.ID, "recovered_") {
			c.RecoveredCalls++
		}
	}
	if callErr != nil {
		c.Error = callErr.Error()
	}
	if err := p.DB.AddCall(&c); err == nil && p.OnCall != nil {
		p.OnCall(c)
	}
}

// Stream records a streamed call once it ends.
func (p *RecordProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if err := p.checkBudget(); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		started := time.Now()
		acc := llm.NewAccumulator()
		var callErr error
		defer func() { p.save(req, acc.Message(), acc.StopReason, acc.Usage, started, callErr) }()
		for ev, err := range p.Inner.Stream(ctx, req) {
			if err != nil {
				callErr = err
				yield(ev, err)
				return
			}
			acc.Add(ev)
			if !yield(ev, nil) {
				callErr = context.Canceled
				return
			}
		}
	}
}

// Complete records a whole-reply call.
func (p *RecordProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := p.checkBudget(); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	started := time.Now()
	msg, stop, u, err := p.Inner.Complete(ctx, req)
	p.save(req, msg, stop, u, started, err)
	return msg, stop, u, err
}
