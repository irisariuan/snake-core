package inspect

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/shared/content"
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
	// remoteIDs keeps the events of another machine apart.
	remoteIDs = 1 << 52
	// roomFor is how many of the largest pictures are kept, and again as
	// many while they come.
	roomFor = 4
)

// Counters are the rules' matches since the program started.
type Counters struct {
	Recorded uint64 `json:"recorded"`
	Blocked  uint64 `json:"blocked"`
	Replaced uint64 `json:"replaced"`
	Routed   uint64 `json:"routed,omitempty"`
	Faked    uint64 `json:"faked,omitempty"`
}

// Hub keeps the newest events for the live viewer, in memory only. The
// zero value is ready. A viewer asks what is new every second or two (After),
// or is told when there is something new (Subscribe).
type Hub struct {
	// KeepAll also keeps requests that no rule matched while no viewer is
	// open. It is set before the first use.
	KeepAll bool
	// Away is how long requests are held after the viewer was last there
	// (0: watchFor). On a phone the person has to leave the viewer to use the
	// app whose requests are held. It is set before the first use.
	Away time.Duration

	room     content.Room
	pictures int // Pictures

	id                                         atomic.Uint64
	recorded, blocked, replaced, routed, faked atomic.Uint64
	asked                                      atomic.Int64 // when After was last called (now)
	seen                                       atomic.Int64 // the same, or a viewer left or chose what is kept
	viewers                                    atomic.Int32 // len(subs)

	mu   sync.Mutex
	seq  uint64
	subs map[*Viewer]struct{}
	ring []Event // in the order they first came
	size int     // of the content in ring, without the pictures
	kept int     // bytes of the pictures in ring
	keep bool    // headers and bodies too
	gen  uint64  // how often keep was switched off
	off  *time.Timer

	hold   *holding    // nil: no request waits
	paused atomic.Bool // hold is set
	held   map[uint64]*heldRequest
	bodies int // bytes of the bodies in held

	origins []origin // the oldest first
}

// Pictures also keeps bodies that are pictures of up to most bytes, while
// contents are kept. Of the pictures too the oldest go first; they do not
// take the place of texts. It is called before the first use.
func (h *Hub) Pictures(most int) {
	h.pictures = most
	h.room.Open(most, roomFor*most)
}

var start = time.Now()

// now is a clock that nobody sets, in ns. It begins at a day, so that 0 is
// long ago. It may stand still while the computer sleeps, which makes the
// times of this package ones that it is awake.
func now() int64 { return int64(24*time.Hour + time.Since(start)) }

func since(t int64) time.Duration { return time.Duration(now() - t) }

// next is a new event's ID. IDs begin at the clock's milliseconds, so that a
// program that starts again does not use those a viewer still shows (unless
// the clock was set back).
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
	case "fake":
		h.faked.Add(1)
	default:
		h.recorded.Add(1)
	}
}

// Counters returns the counters.
func (h *Hub) Counters() Counters {
	return Counters{Recorded: h.recorded.Load(), Blocked: h.blocked.Load(), Replaced: h.replaced.Load(), Routed: h.routed.Load(), Faked: h.faked.Load()}
}

// Watching reports whether a viewer is open: only then is traffic no rule
// is for looked at.
func (h *Hub) Watching() bool {
	if h == nil {
		return false
	}
	long := watchFor
	if h.paused.Load() {
		long = max(long, h.Away)
	}
	return h.viewers.Load() > 0 || since(h.asked.Load()) < long
}

// Viewers is how many viewers Subscribe serves.
func (h *Hub) Viewers() int { return int(h.viewers.Load()) }

// Content reports whether headers and bodies are kept.
func (h *Hub) Content() bool {
	on, _ := h.content()
	return on
}

// content is Content, and what publish takes with an event that began now.
func (h *Hub) content() (on bool, gen uint64) {
	if h == nil {
		return false, 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.keep, h.gen
}

// SetContent has headers and bodies kept or not. Off also drops what was
// kept, and so does having no viewer for contentFor.
func (h *Hub) SetContent(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seen.Store(now())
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
	h.gen++
	h.endHold()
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
		left -= since(h.seen.Load())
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

func (e *Event) imageSize() int { return len(e.ReqImage) + len(e.RespImage) }

// scrub drops an event's content. h.mu is held.
func (h *Hub) scrub(e *Event) {
	h.size -= e.size()
	h.kept -= e.imageSize()
	e.light()
	e.HasContent = false
}

func (e *Event) light() {
	e.ReqHeaders, e.RespHeaders, e.ReqBody, e.RespBody = nil, nil, "", ""
	e.ReqImage, e.RespImage = nil, nil
}

// publish keeps an event, in place of its earlier state, and tells the
// viewers. again: it was published before, so when it is gone it was old, or
// cleared. gen is of the time the event began: its content was dropped if
// contents were switched off since.
func (h *Hub) publish(ev Event, again bool, gen uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	i := len(h.ring) - 1
	for i >= 0 && h.ring[i].ID != ev.ID {
		i--
	}
	if i < 0 && again {
		return
	}
	if i >= 0 {
		ev.ReqImage, ev.RespImage = h.ring[i].ReqImage, h.ring[i].RespImage
	}
	if !h.keep || gen != h.gen {
		ev.light()
		ev.HasContent = false
	}
	h.seq++
	ev.Seq = h.seq
	h.size += ev.size()
	h.kept += ev.imageSize()
	if i >= 0 {
		h.size -= h.ring[i].size()
		h.kept -= h.ring[i].imageSize()
		h.ring[i] = ev
	} else {
		h.ring = append(h.ring, ev)
	}
	if n := len(h.ring) - hubKeep; n > 0 {
		h.ring = slices.DeleteFunc(h.ring, func(e Event) bool {
			if n <= 0 || e.Held == HeldWaiting { // the person has to find it
				return false
			}
			n--
			h.scrub(&e)
			return true
		})
	}
	for i := 0; h.size > contentMax && i < len(h.ring); i++ {
		h.scrub(&h.ring[i])
	}
	h.wake()
}

// wake tells the viewers. h.mu is held.
func (h *Hub) wake() {
	for v := range h.subs {
		select {
		case v.wake <- struct{}{}:
		default: // it knows already
		}
	}
}

// picture adds a body that is a picture to an event it has, unless contents
// were switched off since (gen) or the event is gone. The oldest pictures
// make room for it.
func (h *Hub) picture(id, gen uint64, b []byte, sent bool) {
	if len(b) == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	i := slices.IndexFunc(h.ring, func(e Event) bool { return e.ID == id })
	if i < 0 || !h.keep || gen != h.gen || !h.ring[i].HasContent {
		return
	}
	h.seq++
	h.ring[i].Seq = h.seq
	if sent {
		h.ring[i].ReqImage = b
	} else {
		h.ring[i].RespImage = b
	}
	h.kept += len(b)
	for i := 0; h.kept > roomFor*h.pictures && i < len(h.ring); i++ {
		e := &h.ring[i]
		h.kept -= e.imageSize()
		e.ReqImage, e.RespImage = nil, nil
	}
	h.wake()
}

// Remote keeps an event that another machine intercepted. That one has to be
// told too when contents are switched off (its own SetContent).
func (h *Hub) Remote(ev Event) {
	ev.ID |= remoteIDs
	_, gen := h.content()
	h.publish(ev, false, gen)
}

// Viewer is told when there are new events.
type Viewer struct {
	h    *Hub
	wake chan struct{}
	seq  uint64 // of the newest event it was given
}

// Subscribe opens a viewer. It counts as watching until its Close.
func (h *Hub) Subscribe() *Viewer {
	v := &Viewer{h: h, wake: make(chan struct{}, 1)}
	v.wake <- struct{}{} // for what is kept already
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subs == nil {
		h.subs = map[*Viewer]struct{}{}
	}
	h.subs[v] = struct{}{}
	h.viewers.Store(int32(len(h.subs)))
	return v
}

// Wake has a value when there may be something new for Events, and at first.
// Close does not close it.
func (v *Viewer) Wake() <-chan struct{} { return v.wake }

// Events returns the kept events that are new or changed since the last
// call, with their content; the first call returns all. A viewer that is
// slow misses states in between, and does not slow the traffic. One
// goroutine at a time may call it.
func (v *Viewer) Events() []Event {
	v.h.mu.Lock()
	defer v.h.mu.Unlock()
	var out []Event
	for _, e := range v.h.ring {
		if e.Seq > v.seq {
			out = append(out, e)
		}
	}
	v.seq = v.h.seq
	return out
}

// Close ends the viewer. It may be called again.
func (v *Viewer) Close() {
	h := v.h
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, on := h.subs[v]; !on {
		return
	}
	delete(h.subs, v)
	h.viewers.Store(int32(len(h.subs)))
	h.seen.Store(now())
}

// Live is what a viewer is shown.
type Live struct {
	// Events are those that changed after the Seq asked with, without
	// their content, the oldest first. Seq is what to ask with next.
	Events  []Event `json:"events"`
	Seq     uint64  `json:"seq"`
	Content bool    `json:"content"`
	// Hold are the sites whose requests wait (Hub.Hold).
	Hold []string `json:"hold,omitempty"`
	Counters
}

// After is a viewer asking what is new since seq (0: everything kept).
func (h *Hub) After(seq uint64) Live {
	t := now()
	h.asked.Store(t)
	h.seen.Store(t)
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.since(seq)
}

// Look is After for a list that shows more than requests: it counts as a
// viewer only while contents are kept, so that opening it has nothing looked
// at. Without them only what a rule was for is kept.
func (h *Hub) Look(seq uint64) Live {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.keep {
		t := now()
		h.asked.Store(t)
		h.seen.Store(t)
		return h.since(seq)
	}
	h.asked.Store(0)
	h.ring = slices.DeleteFunc(h.ring, func(e Event) bool {
		if len(e.Matches) > 0 {
			return false
		}
		h.scrub(&e)
		return true
	})
	return h.since(seq)
}

// since is what changed after seq. h.mu is held.
func (h *Hub) since(seq uint64) Live {
	if seq > h.seq {
		seq = 0 // of a helper before this one
	}
	l := Live{Events: []Event{}, Seq: h.seq, Content: h.keep, Hold: h.holding(), Counters: h.Counters()}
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

// Whole returns events with their content, in their order: those with these
// numbers, or all without any.
func (h *Hub) Whole(ids []uint64) []Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []Event{}
	for _, e := range h.ring {
		if len(ids) == 0 || slices.Contains(ids, e.ID) {
			out = append(out, e)
		}
	}
	return out
}

// Stop forgets the events and that a viewer asked. Viewers of Subscribe stay
// until their Close.
func (h *Hub) Stop() {
	h.SetContent(false)
	h.asked.Store(0)
	h.Clear()
}

// Clear drops the kept events.
func (h *Hub) Clear() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ring, h.size, h.kept, h.origins = nil, 0, 0, nil
	if on := h.hold; on != nil {
		// What waits is no longer shown, so it goes on.
		h.hold = &holding{lines: on.lines, sites: on.sites, over: make(chan struct{})}
		close(on.over)
	}
}
