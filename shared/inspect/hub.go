package inspect

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	hubKeep = 200 // events kept
	// contentMax bounds the headers and bodies kept in all, the oldest
	// going first.
	contentMax = 4 << 20
	// watchFor is how long after it last asked a viewer counts as open:
	// they ask every second or two.
	watchFor = 15 * time.Second
	// contentFor is how long "show content" stays on without a viewer.
	contentFor = 10 * time.Minute
	// waiting is how many events a viewer that is told of them (Subscribe)
	// may be behind.
	waiting = 256
	// remoteIDs keeps the events of another machine apart.
	remoteIDs = 1 << 52
)

// Counters are the rules' matches since the program started.
type Counters struct {
	Recorded uint64 `json:"recorded"`
	Blocked  uint64 `json:"blocked"`
	Replaced uint64 `json:"replaced"`
	Routed   uint64 `json:"routed,omitempty"`
}

// Hub keeps the newest events for the live viewer, in memory only. The
// zero value is ready. A viewer asks what is new (After), or is told of each
// event as it happens (Subscribe).
type Hub struct {
	// KeepAll also keeps requests that no rule matched while no viewer is
	// open. It is set before the first use.
	KeepAll bool

	id                                  atomic.Uint64
	recorded, blocked, replaced, routed atomic.Uint64
	asked                               atomic.Int64 // when a viewer last asked (Unix ns)
	seen                                atomic.Int64 // the same, or left, or chose what is kept
	viewers                             atomic.Int32 // len(subs)

	mu   sync.Mutex
	seq  uint64
	subs map[chan Event]struct{}
	ring []Event // by ID, those of each machine
	size int     // of the content in ring
	keep bool    // headers and bodies too
	off  *time.Timer
}

// next is a new event's ID. IDs begin at the clock's milliseconds, so that
// after a restart they are still larger than those another machine or a
// viewer was sent before.
func (h *Hub) next() uint64 {
	h.id.CompareAndSwap(0, uint64(max(time.Now().UnixMilli(), 1)))
	return h.id.Add(1)
}

func (h *Hub) count(action string) {
	switch action {
	case "block":
		h.blocked.Add(1)
	case "replace":
		h.replaced.Add(1)
	case "route":
		h.routed.Add(1)
	default:
		h.recorded.Add(1)
	}
}

// Counters returns the counters.
func (h *Hub) Counters() Counters {
	return Counters{Recorded: h.recorded.Load(), Blocked: h.blocked.Load(), Replaced: h.replaced.Load(), Routed: h.routed.Load()}
}

// Watching reports whether a viewer is open: only then is traffic no rule
// is for looked at.
func (h *Hub) Watching() bool {
	return h != nil && (h.viewers.Load() > 0 || time.Since(time.Unix(0, h.asked.Load())) < watchFor)
}

// Viewers is how many viewers Subscribe serves.
func (h *Hub) Viewers() int { return int(h.viewers.Load()) }

// Content reports whether headers and bodies are kept.
func (h *Hub) Content() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.keep
}

// SetContent has headers and bodies kept or not. Off also drops what was
// kept, and so does having no viewer for contentFor.
func (h *Hub) SetContent(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().UnixNano()
	h.seen.Store(now)
	if on {
		h.asked.Store(now)
	}
	h.setContent(on)
}

// setContent is SetContent with h.mu held.
func (h *Hub) setContent(on bool) {
	h.keep = on
	if h.off != nil {
		h.off.Stop()
		h.off = nil
	}
	if on {
		h.off = time.AfterFunc(contentFor, h.expire)
		return
	}
	for i := range h.ring {
		h.scrub(&h.ring[i])
	}
}

// expire ends SetContent(true) once there was no viewer for contentFor.
func (h *Hub) expire() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.keep {
		return
	}
	left := contentFor
	if len(h.subs) == 0 {
		left -= time.Since(time.Unix(0, h.seen.Load()))
	}
	if left <= 0 {
		h.setContent(false)
		return
	}
	h.off.Reset(left)
}

func (e *Event) size() int {
	n := len(e.ReqBody) + len(e.RespBody)
	for _, l := range e.ReqHeaders {
		n += len(l)
	}
	for _, l := range e.RespHeaders {
		n += len(l)
	}
	return n
}

// scrub drops an event's content. h.mu is held.
func (h *Hub) scrub(e *Event) {
	h.size -= e.size()
	e.light()
	e.HasContent = false
}

func (e *Event) light() { e.ReqHeaders, e.RespHeaders, e.ReqBody, e.RespBody = nil, nil, "", "" }

// place is where in the ring an event belongs, and whether an earlier state
// of it is there. h.mu is held.
func (h *Hub) place(id uint64) (at int, had bool) {
	at = len(h.ring)
	for i := len(h.ring) - 1; i >= 0; i-- {
		switch other := h.ring[i].ID; {
		case other == id:
			return i, true
		case other&remoteIDs != id&remoteIDs:
		case other < id:
			return at, false
		default:
			at = i
		}
	}
	return at, false
}

// publish keeps an event, in place of its earlier state, and tells the
// viewers.
func (h *Hub) publish(ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	ev.Seq = h.seq
	if !h.keep { // switched off since the exchange began
		ev.light()
		ev.HasContent = false
	}
	for ch := range h.subs {
		select {
		case ch <- ev:
		default: // a slow viewer misses events rather than slowing traffic
		}
	}
	i, had := h.place(ev.ID)
	switch {
	case had:
		h.size += ev.size() - h.ring[i].size()
		h.ring[i] = ev
	case i == 0 && len(h.ring) >= hubKeep:
		return // older than all that is kept
	default:
		h.size += ev.size()
		h.ring = slices.Insert(h.ring, i, ev)
	}
	if n := len(h.ring) - hubKeep; n > 0 {
		for i := range h.ring[:n] {
			h.scrub(&h.ring[i])
		}
		h.ring = slices.Delete(h.ring, 0, n)
	}
	for i := 0; h.size > contentMax && i < len(h.ring); i++ {
		h.scrub(&h.ring[i])
	}
}

// Remote keeps an event that another machine intercepted.
func (h *Hub) Remote(ev Event) {
	ev.ID |= remoteIDs
	h.publish(ev)
}

// Subscribe returns the kept events and a channel of new ones, with their
// content. cancel must be called.
func (h *Hub) Subscribe() (past []Event, ch <-chan Event, cancel func()) {
	c := make(chan Event, waiting)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subs == nil {
		h.subs = map[chan Event]struct{}{}
	}
	h.subs[c] = struct{}{}
	h.viewers.Store(int32(len(h.subs)))
	return slices.Clone(h.ring), c, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, on := h.subs[c]; !on {
			return
		}
		delete(h.subs, c)
		h.viewers.Store(int32(len(h.subs)))
		h.seen.Store(time.Now().UnixNano())
	}
}

// Live is what a viewer is shown.
type Live struct {
	// Events are those that changed after the Seq asked with, without
	// their content, the oldest first. Seq is what to ask with next.
	Events  []Event `json:"events"`
	Seq     uint64  `json:"seq"`
	Content bool    `json:"content"`
	Counters
}

// After is a viewer asking what is new since seq (0: everything kept).
func (h *Hub) After(seq uint64) Live {
	now := time.Now().UnixNano()
	h.asked.Store(now)
	h.seen.Store(now)
	h.mu.Lock()
	defer h.mu.Unlock()
	if seq > h.seq {
		seq = 0 // of a helper before this one
	}
	l := Live{Events: []Event{}, Seq: h.seq, Content: h.keep, Counters: h.Counters()}
	for _, e := range h.ring {
		if e.Seq > seq {
			e.light()
			l.Events = append(l.Events, e)
		}
	}
	return l
}

// Event returns one event with its content.
func (h *Hub) Event(id uint64) (Event, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.ring {
		if e.ID == id {
			return e, true
		}
	}
	return Event{}, false
}

// Stop forgets the events and the viewer.
func (h *Hub) Stop() {
	h.SetContent(false)
	h.asked.Store(0)
	h.Clear()
}

// Clear drops the kept events.
func (h *Hub) Clear() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ring, h.size = nil, 0
}
