package pipeline

import (
	"context"
	"sync"

	"github.com/blackcow02/vuln2own/internal/core"
)

// Hub fans triage run events out to subscribers and keeps event history for
// late subscribers.
type Hub struct {
	mu   sync.Mutex
	runs map[string]*runState
}

type runState struct {
	events []core.Event
	subs   map[chan core.Event]struct{}
	done   bool
}

// NewHub returns an empty event hub.
func NewHub() *Hub {
	return &Hub{runs: make(map[string]*runState)}
}

func (h *Hub) ensure(runID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.runs[runID]; !ok {
		h.runs[runID] = &runState{subs: make(map[chan core.Event]struct{})}
	}
}

func (h *Hub) emit(runID string, ev core.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.runs[runID]
	if !ok {
		st = &runState{subs: make(map[chan core.Event]struct{})}
		h.runs[runID] = st
	}
	ev.RunID = runID
	st.events = append(st.events, ev)
	for ch := range st.subs {
		select {
		case ch <- ev:
		default:
			// Slow subscriber: drop this event rather than block the run.
		}
	}
}

func (h *Hub) finish(runID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.runs[runID]
	if !ok {
		return
	}
	st.done = true
	for ch := range st.subs {
		close(ch)
		delete(st.subs, ch)
	}
}

// subscribe returns a channel that first replays the run's history and then
// receives live events until the run finishes or ctx is cancelled.
func (h *Hub) subscribe(ctx context.Context, runID string) (<-chan core.Event, error) {
	h.mu.Lock()
	st, ok := h.runs[runID]
	if !ok {
		h.mu.Unlock()
		return nil, core.ErrNotFound
	}
	ch := make(chan core.Event, len(st.events)+64)
	for _, ev := range st.events {
		ch <- ev
	}
	if st.done {
		close(ch)
		h.mu.Unlock()
		return ch, nil
	}
	st.subs[ch] = struct{}{}
	h.mu.Unlock()

	go func() {
		<-ctx.Done()
		h.unsubscribe(runID, ch)
	}()
	return ch, nil
}

func (h *Hub) unsubscribe(runID string, ch chan core.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.runs[runID]
	if !ok {
		return
	}
	if _, ok := st.subs[ch]; ok {
		delete(st.subs, ch)
		close(ch)
	}
}
