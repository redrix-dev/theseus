package engine

import (
	"sync"

	"github.com/redrix-dev/theseus/internal/store"
)

// Bus fans thread events out to live subscribers (the UI's event streams).
type Bus struct {
	mu   sync.Mutex
	subs map[string]map[chan store.Event]struct{}
}

func newBus() *Bus { return &Bus{subs: map[string]map[chan store.Event]struct{}{}} }

// Subscribe returns a channel of events for a thread ("*" = every thread)
// and a cancel func.
func (b *Bus) Subscribe(threadID string) (<-chan store.Event, func()) {
	ch := make(chan store.Event, 512)
	b.mu.Lock()
	if b.subs[threadID] == nil {
		b.subs[threadID] = map[chan store.Event]struct{}{}
	}
	b.subs[threadID][ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.subs[threadID], ch)
		b.mu.Unlock()
	}
}

// Publish delivers e without blocking; a subscriber that falls behind drops events.
func (b *Bus) Publish(e store.Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, key := range []string{e.ThreadID, "*"} {
		for ch := range b.subs[key] {
			select {
			case ch <- e:
			default:
			}
		}
	}
}
