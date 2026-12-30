package inspect

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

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
	// Away is how long messages are held after the viewer was last there
	// (0: watchFor). On a phone the person has to leave the viewer to use the
	// app whose requests are held. It is set before the first use.
	Away time.Duration
	// Replies is the longest text, in bytes, of an answer that can be edited
	// while it is held (0: as of a request). It is set before the first use.
	Replies int
	// Streams is how much of the text of a stream is kept in memory, in bytes
	// (0: content.StreamLimit). It is set before the first use.
	Streams int

	room     content.Room
	pictures int            // Pictures
	store    *content.Store // Files
	start    int            // Files
	most     atomic.Int64   // KeepUpTo
	unseen   atomic.Bool    // KeepUnseen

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

	hold   *holding    // nil: nothing waits
	paused atomic.Bool // hold is set
	held   map[uint64]*heldMessage
	bodies int        // bytes of the bodies in held
	texts  sync.Mutex // one text for Protobuf is made at a time

	origins []origin // the oldest first
}

// Pictures also keeps bodies that are pictures of up to most bytes, while
// contents are kept. Of the pictures too the oldest go first; they do not
// take the place of texts. It is called before the first use.
func (h *Hub) Pictures(most int) {
	h.pictures = most
	h.room.Open(most, roomFor*most)
}

// Files has the hub keep large bodies in a store, of which Event gives up to
// start bytes. It is called before the first use.
func (h *Hub) Files(s *content.Store, start int) { h.store, h.start = s, start }

// KeepUpTo is how much of one body is kept while contents are: up to most
// bytes, all of it (below 0), or the start of a text and small pictures (0).
// A large body is there a moment after its exchange has ended.
// It holds for the requests that begin from now on, and needs Files; texts of
// WebSockets are kept in memory, up to heldMax, from the next one on.
func (h *Hub) KeepUpTo(most int64) { h.most.Store(most) }

// Most is what KeepUpTo set.
func (h *Hub) Most() int64 { return h.most.Load() }

// KeepUnseen is whether what goes through is looked at while no viewer is open
// too, and every request kept. Headers and bodies are kept only as SetContent
// says, as ever. Once it is off, the requests that no rule matched are gone,
// unless a viewer has their contents kept.
func (h *Hub) KeepUnseen(on bool) {
	if was := h.unseen.Swap(on); !was || on || h.KeepAll {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.keep {
		h.ring = slices.DeleteFunc(h.ring, func(e Event) bool { return len(e.Matches) == 0 && !e.Again })
	}
}

var began = time.Now()

// now is a clock that nobody sets, in ns. It begins at a day, so that 0 is
// long ago. It may stand still while the computer sleeps, which makes the
// times of this package ones that it is awake.
func now() int64 { return int64(24*time.Hour + time.Since(began)) }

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
	case "slow":
	case "replace", "append", "header":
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

// Looks reports whether traffic that no rule is for is looked at: while a
// viewer is open, or always (KeepUnseen).
func (h *Hub) Looks() bool { return h != nil && h.unseen.Load() || h.Watching() }

// Watching reports whether a viewer is open.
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
	on, _, _ := h.content()
	return on
}

// content is Content, and what publish and the store take with an event that
// began now.
func (h *Hub) content() (on bool, gen, turn uint64) {
	if h == nil {
		return false, 0, 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.keep && h.store != nil {
		turn = h.store.Turn()
	}
	return h.keep, h.gen, turn
}

// SetContent has headers and bodies kept or not. Off also drops those that were
// kept, and the requests that only the browser told of: it tells them for this
// alone. Having no viewer for contentFor is off too.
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
	h.ring = slices.DeleteFunc(h.ring, func(e Event) bool { return e.Browser != nil })
	h.clear()
}

// clear drops the files, also of bodies that are still coming. h.mu is held.
func (h *Hub) clear() {
	if h.store != nil {
		h.store.Clear()
	}
}

// Flush waits up to most until the store has written and deleted what it was
// told to by now.
func (h *Hub) Flush(most time.Duration) {
	if h.store != nil {
		h.store.Wait(most)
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
	n := len(e.ReqBody) + len(e.RespBody) + len(e.ReqData) + len(e.RespData) + e.texts + e.Before.size()
	for _, l := range e.ReqHeaders {
		n += len(l)
	}
	for _, l := range e.RespHeaders {
		n += len(l)
	}
	for _, w := range []*Whole{e.ReqWhole, e.RespWhole} {
		if w != nil {
			n += w.memory
		}
	}
	return n
}

func (e *Event) imageSize() int { return len(e.ReqImage) + len(e.RespImage) }

// spare is how much room free makes.
func (e *Event) spare() int {
	n := e.size()
	for _, w := range []*Whole{e.ReqWhole, e.RespWhole} {
		if w != nil && !e.Done {
			n -= w.memory
		}
	}
	return n
}

// free is scrub to make room. Of a request that goes on the bodies in the store
// stay: they are still written, and take next to no memory. Its next state
// brings the rest back; until then it is out as one without. h.mu is held.
func (h *Hub) free(e *Event) {
	if e.Done {
		h.scrub(e)
		return
	}
	h.size -= e.spare()
	was := *e
	e.light()
	e.ReqImage, e.RespImage, e.ReqWhole, e.RespWhole = was.ReqImage, was.RespImage, was.ReqWhole, was.RespWhole
	e.Compares, e.freed = false, true
}

// out is e for those who ask: with all of its content, or none.
func (e Event) out() Event {
	if e.freed {
		news, texts := e.Messages, e.texts
		e.light()
		e.Messages, e.texts = news, texts
		e.HasContent, e.ReqMore, e.RespMore = false, false, false
	}
	return e
}

// has reports whether the hub has an event, and keeps contents of the time gen.
func (h *Hub) has(id, gen uint64) (event, contents bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.ContainsFunc(h.ring, func(e Event) bool { return e.ID == id }), h.keep && gen == h.gen
}

// scrub drops an event's content. h.mu is held.
func (h *Hub) scrub(e *Event) {
	h.size -= e.size()
	h.kept -= e.imageSize()
	for _, w := range []*Whole{e.ReqWhole, e.RespWhole} {
		if w != nil {
			w.kept.Remove()
		}
	}
	e.light()
	e.HasContent, e.Compares = false, false
}

// WithoutData is e without what no app reads: it gets that parsed.
func (e Event) WithoutData() Event {
	e.ReqData, e.RespData = nil, nil
	return e
}

func (e *Event) light() {
	e.ReqHeaders, e.RespHeaders, e.ReqBody, e.RespBody = nil, nil, "", ""
	e.ReqData, e.RespData, e.ReqImage, e.RespImage = nil, nil, nil, nil
	e.Messages, e.texts = nil, 0
	e.ReqWhole, e.RespWhole = nil, nil
	e.Before = nil
}

// publish keeps an event, in place of its earlier state, and tells the
// viewers. again: it was published before, so when it is gone it was old, or
// cleared. gen is of the time the event began: its content was dropped if
// contents were switched off since. newsGen is the same for ev.Messages, which
// are those that are new. An event that got one comes back: a WebSocket stays
// open for longer than the list is.
func (h *Hub) publish(ev Event, again bool, gen, newsGen uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.put(ev, again, gen, newsGen)
}

// put is publish. h.mu is held.
func (h *Hub) put(ev Event, again bool, gen, newsGen uint64) {
	i := len(h.ring) - 1
	for i >= 0 && h.ring[i].ID != ev.ID {
		i--
	}
	news := ev.Messages
	if !h.keep || newsGen != h.gen {
		news = nil
	}
	if i < 0 && again && len(news) == 0 {
		return
	}
	if i >= 0 {
		ev.ReqImage, ev.RespImage = h.ring[i].ReqImage, h.ring[i].RespImage
		ev.ReqWhole, ev.RespWhole = h.ring[i].ReqWhole, h.ring[i].RespWhole
	}
	if !h.keep || gen != h.gen {
		ev.light()
		ev.HasContent = false
	}
	ev.Compares = ev.HasContent && (ev.Before != nil || ev.Went != "")
	h.seq++
	ev.Seq, ev.Messages, ev.texts = h.seq, nil, 0
	if i >= 0 {
		ev.Messages, ev.texts = h.ring[i].Messages, h.ring[i].texts
	}
	for _, m := range news {
		h.add(&ev, m)
	}
	h.size += ev.size()
	h.kept += ev.imageSize()
	if i >= 0 {
		h.size -= h.ring[i].size()
		h.kept -= h.ring[i].imageSize()
		h.ring[i] = ev
	} else {
		h.ring = append(h.ring, ev)
	}
	if len(h.ring) > hubKeep {
		// The oldest that is over: the person has to find one that waits, and
		// a WebSocket or a stream is still in use, but not more than half of
		// the list is for those.
		open := 0
		for i := range h.ring {
			if h.ring[i].open() {
				open++
			}
		}
		i := 0
		if open <= hubKeep/2 {
			i = slices.IndexFunc(h.ring, func(e Event) bool { return !e.open() && e.Held != HeldWaiting && e.HeldAnswer != HeldWaiting })
		} else {
			i = slices.IndexFunc(h.ring, func(e Event) bool { return e.open() })
		}
		i = max(i, 0)
		h.scrub(&h.ring[i])
		h.ring = slices.Delete(h.ring, i, i+1)
	}
	h.fit(ev.ID)
	h.wake()
}

// open reports whether it is a WebSocket or a stream that goes on.
func (e *Event) open() bool { return (e.WebSocket || e.Stream) && !e.Done }

// fit makes room for the content of the event id, which goes last: the oldest
// of what is over goes first, then that of what goes on, but not all of it
// for the messages of open WebSockets. h.mu is held.
func (h *Hub) fit(id uint64) {
	for h.size > contentMax {
		first, last, long, going, texts := -1, -1, -1, -1, 0
		for i := range h.ring {
			e := &h.ring[i]
			switch {
			case e.open() && len(e.Messages) > 1:
				if texts += e.texts; long < 0 || e.texts > h.ring[long].texts {
					long = i
				}
			case e.ID == id || e.spare() == 0:
			case !e.Done:
				if going < 0 {
					going = i
				}
			case first < 0:
				first = i
			}
			if e.ID == id {
				last = i
			}
		}
		switch {
		case long >= 0 && (first < 0 || texts > contentMax/2):
			e := &h.ring[long]
			was := e.texts
			e.trim(messagesKeep, was/2)
			h.size -= was - e.texts
		case first >= 0:
			h.free(&h.ring[first])
		case going >= 0:
			h.free(&h.ring[going])
		case last >= 0 && h.ring[last].spare() > 0:
			h.free(&h.ring[last])
		default:
			return
		}
	}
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

// whole adds a body in the store to an event, as picture does, or says how much
// of it there is by now. It is deleted if the event is gone.
func (h *Hub) whole(id, gen uint64, w *Whole, sent bool) {
	w.memory = w.kept.Memory()
	h.mu.Lock()
	defer h.mu.Unlock()
	i := slices.IndexFunc(h.ring, func(e Event) bool { return e.ID == id })
	if i < 0 || !h.keep || gen != h.gen || !h.ring[i].HasContent {
		w.kept.Remove()
		return
	}
	h.seq++
	h.ring[i].Seq = h.seq
	at := &h.ring[i].RespWhole
	if sent {
		at = &h.ring[i].ReqWhole
	}
	if *at != nil { // what was there of it while it came
		h.size -= (*at).memory
	}
	*at = w
	h.size += w.memory
	h.fit(id)
	h.wake()
}

// written takes the body of an event's request (sent) or answer out of the
// store: the person wrote another one.
func (h *Hub) written(id uint64, sent bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.ring {
		if h.ring[i].ID != id {
			continue
		}
		w := &h.ring[i].RespWhole
		if sent {
			w = &h.ring[i].ReqWhole
		}
		if *w != nil {
			h.size -= (*w).memory
			(*w).kept.Remove()
			*w = nil
		}
	}
}

// Remote keeps an event that another machine intercepted. That one has to be
// told too when contents are switched off (its own SetContent).
func (h *Hub) Remote(ev Event) {
	_, gen, _ := h.content()
	h.publish(remote(ev), false, gen, gen)
}

func remote(ev Event) Event {
	ev.ID |= remoteIDs
	ev.ReqWhole, ev.RespWhole = nil, nil // Body cannot read them here
	return ev
}

// toldNear is how far apart the browser and the proxy may note one request.
const toldNear = 5 * time.Second

// Told keeps a request that only the browser told of (Event.Browser). One that
// was seen on its way is there already, with more. It is no viewer asking.
// Nothing is kept once contents are not.
func (h *Hub) Told(ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.keep {
		return
	}
	seen := slices.ContainsFunc(h.ring, func(e Event) bool {
		return e.Browser == nil && e.Host == ev.Host && e.Path == ev.Path && e.Time.Sub(ev.Time).Abs() < toldNear
	})
	if !seen {
		h.put(remote(ev), false, h.gen, h.gen)
	}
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
// call, with their content, of the messages only the new ones; the first call
// returns all. A viewer that is
// slow misses states in between, and does not slow the traffic. One
// goroutine at a time may call it.
func (v *Viewer) Events() []Event {
	v.h.mu.Lock()
	defer v.h.mu.Unlock()
	var out []Event
	for _, e := range v.h.ring {
		if e.Seq > v.seq {
			e.since(v.seq)
			out = append(out, e.out())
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
	// Stay: requests that no rule was for stay when contents are switched off.
	// (A helper before this one says nothing, and removes them.)
	Stay bool `json:"stay"`
	// Hold are the sites of which something waits, and HoldWhat is what
	// (Hub.Hold).
	Hold     []string `json:"hold,omitempty"`
	HoldWhat string   `json:"hold_what,omitempty"`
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

// since is what changed after seq. h.mu is held.
func (h *Hub) since(seq uint64) Live {
	if seq > h.seq {
		seq = 0 // of a helper before this one
	}
	l := Live{Events: []Event{}, Seq: h.seq, Content: h.keep, Stay: true, Counters: h.Counters()}
	l.Hold, l.HoldWhat = h.holding()
	for _, e := range h.ring {
		if e.Seq > seq {
			e = e.out()
			e.light()
			l.Events = append(l.Events, e)
		}
	}
	return l
}

// Event returns one event with its content.
func (h *Hub) Event(id uint64) (Event, bool) {
	e, ok := h.event(id)
	h.readRequest(&e)
	if e.RespWhole != nil {
		e.RespBody, e.RespData, e.RespImage, e.RespCut = h.beginning(e.RespWhole, e.RespHeaders)
		e.RespMore = e.RespMore && e.RespWhole.Size <= int64(h.start)
	}
	return e, ok
}

// readRequest is the part of Event for the request.
func (h *Hub) readRequest(e *Event) {
	if e.ReqWhole != nil {
		e.ReqBody, e.ReqData, e.ReqImage, e.ReqCut = h.beginning(e.ReqWhole, e.ReqHeaders)
		e.ReqMore = e.ReqMore && e.ReqWhole.Size <= int64(h.start)
	}
}

func (h *Hub) event(id uint64) (Event, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.ring {
		if e.ID == id {
			return e.out(), true
		}
	}
	return Event{}, false
}

// Has returns the numbers of the events it has, in their order: of these, or
// of all without any.
func (h *Hub) Has(ids []uint64) []uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []uint64
	for _, e := range h.ring {
		if len(ids) == 0 || slices.Contains(ids, e.ID) {
			out = append(out, e.ID)
		}
	}
	return out
}

// beginning is what Event gives of a body in the store: the start of a text
// or of Protobuf (data), a picture that is whole and not too large, and of others
// nothing.
func (h *Hub) beginning(w *Whole, headers []string) (text string, data, picture []byte, cut bool) {
	mt := contentType(headers)
	isPicture := !content.TextLike(mt) && strings.HasPrefix(strings.ToLower(mt), "image/")
	isData := content.Protobuf(mt)
	most := int64(h.start)
	if isPicture {
		most = int64(h.pictures)
	}
	if isPicture && (w.Cut || w.Size > most) || !isPicture && !isData && !content.TextLike(mt) {
		return "", nil, nil, false
	}
	b := make([]byte, min(w.Size, most))
	if n, err := w.kept.ReadAt(b, 0); n < len(b) || err != nil && err != io.EOF {
		return "", nil, nil, false // it was deleted meanwhile
	}
	if isPicture {
		return "", nil, b, false
	}
	if isData {
		return "", b, nil, w.Cut || w.Size > most
	}
	if cut = w.Cut || w.Size > most; cut { // not in the middle of a letter
		for i := 1; i <= utf8.UTFMax && i <= len(b); i++ {
			if utf8.RuneStart(b[len(b)-i]) {
				if !utf8.FullRune(b[len(b)-i:]) {
					b = b[:len(b)-i]
				}
				break
			}
		}
	}
	return string(b), nil, nil, cut
}

func contentType(headers []string) string { return header(headers, "content-type") }

func header(lines []string, name string) string {
	for _, l := range lines {
		if n, v, _ := strings.Cut(l, ":"); strings.EqualFold(n, name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Body is what is kept of a body, all of it and without its encoding.
type Body struct {
	io.ReaderAt
	Size int64
	Cut  bool // it was longer
}

// Body returns the body of a request (sent), or of its answer. false: nothing
// of it is kept.
func (h *Hub) Body(id uint64, sent bool) (Body, bool) {
	e, _ := h.event(id)
	w, text, data, picture, cut := e.RespWhole, e.RespBody, e.RespData, e.RespImage, e.RespCut
	if sent {
		w, text, data, picture, cut = e.ReqWhole, e.ReqBody, e.ReqData, e.ReqImage, e.ReqCut
	}
	switch {
	case w != nil:
		return Body{w.kept, w.Size, w.Cut}, true
	case len(picture) > 0:
		return Body{bytes.NewReader(picture), int64(len(picture)), false}, true
	case len(data) > 0:
		return Body{bytes.NewReader(data), int64(len(data)), cut}, true
	case text != "":
		return Body{strings.NewReader(text), int64(len(text)), cut}, true
	}
	return Body{}, false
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
		h.hold = &holding{what: on.what, lines: on.lines, sites: on.sites, over: make(chan struct{})}
		close(on.over)
	}
	h.clear()
}
