package inspect

import (
	"cmp"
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
)

// Counters are the rules' matches since the helper started.
type Counters struct {
	Recorded uint64 `json:"recorded"`
	Blocked  uint64 `json:"blocked"`
	Replaced uint64 `json:"replaced"`
}

// Hub keeps the newest events for the live viewer, in memory only. The
// zero value is ready.
type Hub struct {
	id                          atomic.Uint64
	recorded, blocked, replaced atomic.Uint64
	asked                       atomic.Int64 // when a viewer last asked (Unix ns)

	mu   sync.Mutex
	seq  uint64
	ring []Event // by ID
	size int     // of the content in ring
	keep bool    // headers and bodies too
	off  *time.Timer
}

func (h *Hub) count(action string) {
	switch action {
	case "block":
		h.blocked.Add(1)
	case "replace":
		h.replaced.Add(1)
	default:
		h.recorded.Add(1)
	}
}

// Counters returns the counters.
func (h *Hub) Counters() Counters {
	return Counters{Recorded: h.recorded.Load(), Blocked: h.blocked.Load(), Replaced: h.replaced.Load()}
}

// Watching reports whether a viewer is open: only then is traffic no rule
// is for looked at.
func (h *Hub) Watching() bool { return time.Since(time.Unix(0, h.asked.Load())) < watchFor }

// content reports whether headers and bodies are kept.
func (h *Hub) content() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.keep
}

// SetContent has headers and bodies kept or not. Off also drops what was
// kept, and so does having no viewer for contentFor.
func (h *Hub) SetContent(on bool) {
	h.asked.Store(time.Now().UnixNano())
	h.mu.Lock()
	defer h.mu.Unlock()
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

// expire ends SetContent(true) once no viewer has asked for contentFor.
func (h *Hub) expire() {
	left := contentFor - time.Since(time.Unix(0, h.asked.Load()))
	if left <= 0 {
		h.SetContent(false)
		h.asked.Store(0)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.off != nil {
		h.off.Reset(left)
	}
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

// publish keeps an event, in place of its earlier state.
func (h *Hub) publish(ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	ev.Seq = h.seq
	h.size += ev.size()
	i, had := slices.BinarySearchFunc(h.ring, ev.ID, func(e Event, id uint64) int { return cmp.Compare(e.ID, id) })
	switch {
	case had:
		h.size -= h.ring[i].size()
		h.ring[i] = ev
	case i == 0 && len(h.ring) >= hubKeep:
		h.size -= ev.size() // older than all that is kept
		return
	default:
		h.ring = slices.Insert(h.ring, i, ev)
	}
	if !h.keep { // switched off since the exchange began
		h.scrub(&h.ring[i])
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
	h.asked.Store(time.Now().UnixNano())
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
