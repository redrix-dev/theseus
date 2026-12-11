package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// Breaker stops a model from repeating a call that already failed.
//
// After Limit failures of the same tool with the same arguments, the next
// identical call is blocked with a pointed message instead of being run. If
// the model keeps sending it anyway, the run is cancelled with ErrStuck as the
// cause once that call has failed (or been blocked) Limit*3 times.
//
// Failures are fed in through Observe, from the loop's tool_use/tool_result
// events, rather than through PostToolUse: norma rejects unknown tools and
// schema-invalid input before hooks run, and those are exactly the failures a
// weak model repeats.
type Breaker struct {
	Limit  int
	Cancel context.CancelCauseFunc

	mu    sync.Mutex
	fails map[string]int
}

// ErrStuck is the cancel cause when the breaker gives up on a run.
var ErrStuck = fmt.Errorf("stopped: the model kept repeating a tool call that already failed")

func key(name string, input []byte) string {
	h := sha256.Sum256(append([]byte(name+"\x00"), input...))
	return hex.EncodeToString(h[:8])
}

func (b *Breaker) limit() int {
	if b.Limit > 0 {
		return b.Limit
	}
	return 2
}

// Observe records one finished call.
func (b *Breaker) Observe(name string, input []byte, isErr bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fails == nil {
		b.fails = map[string]int{}
	}
	k := key(name, input)
	if !isErr {
		delete(b.fails, k)
		return
	}
	b.fails[k]++
	if b.fails[k] >= b.limit()*3 && b.Cancel != nil {
		b.Cancel(ErrStuck)
	}
}

// PreToolUse blocks a call that has already failed Limit times.
func (b *Breaker) PreToolUse(_ context.Context, name string, input []byte) (bool, string, []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.fails[key(name, input)]
	if n < b.limit() {
		return false, "", nil
	}
	return true, fmt.Sprintf("this exact %s call has already failed %d times. Do not send it again. Change the arguments, use a different tool, or record what you know as inferred and move on.", name, n), nil
}

// PostToolUse is unused; see Observe.
func (b *Breaker) PostToolUse(context.Context, string, []byte, []byte, bool) {}

// Stop never prevents stopping.
func (b *Breaker) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}
