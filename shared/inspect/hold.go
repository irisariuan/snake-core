package inspect

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/protobuf"
	"github.com/irisariuan/snake-core/shared/sitelist"
)

// Holding requests and answers (reply.go): those of the sites a viewer names
// wait, after the rules changed them, until the person has edited them, let
// them go or stopped them. Nothing of it is saved. An app never waits for good:
// they go on unchanged once no viewer is open, contents are no longer kept, or
// after holdFor; and one that nobody answered in all that time ends the
// holding.

const (
	holdFor = 5 * time.Minute
	// Of a body that is not read yet: until it is, nobody notices when the
	// app goes away.
	holdUnread = 2 * time.Minute
	holdMax    = 50 // at once; more go on
	// Bodies up to holdBody can be edited, as long as all that are held
	// stay below holdBodies.
	holdBody   = 256 << 10
	holdBodies = 2 << 20
	holdLines  = 50
)

// holdLook is how often a held request looks whether somebody is there.
var holdLook = time.Second

// What of a site waits (Hub.Hold). HoldRequests is "" as that is what older
// apps mean, which do not say.
const (
	HoldRequests = ""
	HoldAnswers  = "answers"
	HoldBoth     = "both"
)

// Event.Held and Event.HeldAnswer.
const (
	HeldWaiting = "waiting"
	HeldSent    = "sent"    // as it was
	HeldChanged = "changed" // the event is what was sent
	HeldStopped = "stopped"
)

// Answer is what the person decided about a held request.
type Answer struct {
	Stop bool `json:"stop"`
	// Draft is what is sent instead; nil: the request as it is.
	Draft *Draft `json:"draft"`

	reply *Reply // of a held answer (Hub.LetReplyGo)
}

type holding struct {
	what  string
	lines []string
	sites *sitelist.List
	over  chan struct{} // closed when it ends
}

// holds reports whether the answers of a site wait, or else its requests.
func (o *holding) holds(host string, answers bool) bool {
	return (o.what == HoldBoth || answers == (o.what == HoldAnswers)) && o.sites.Covers(host)
}

type heldMessage struct {
	draft  Draft
	reply  *Reply // an answer waits, and not a request
	method string // of its request
	host   string
	to     string // the site it goes to
	scheme string // and how
	size   int
	proto  protobuf.Format // of the body, if it is shown as a text
	answer chan Answer     // one place: the first answer counts
}

var (
	errNotHeld  = errors.New("this request is no longer waiting")
	errNotOn    = errors.New("switch Live Traffic on first")
	errHeldSite = errors.New("a paused request can only go to the site it was made for")
	errHeldBody = errors.New("the body of this request goes as it is and cannot be changed")
	errHoldWhat = errors.New("only requests, answers or both can be paused")
)

// Hold has requests to these sites wait, their answers or both, in place of
// what was named before: names as in the list of sites, "*" for all. None:
// nothing waits, and what waits goes on.
func (h *Hub) Hold(lines []string, what string) error {
	if what != HoldRequests && what != HoldAnswers && what != HoldBoth {
		return errHoldWhat
	}
	var kept []string
	for _, l := range lines {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		s, err := sitelist.Read(l)
		if err != nil {
			return err
		}
		if s.Action != nil {
			return fmt.Errorf("%q is a rule: only names of sites can be paused", shorten(l, 60))
		}
		kept = append(kept, l)
	}
	if len(kept) > holdLines {
		return fmt.Errorf("at most %d sites can be paused", holdLines)
	}
	var on *holding
	if len(kept) > 0 {
		if on = (&holding{what: what, lines: kept, sites: sitelist.Compile(nil, sitelist.Everywhere(kept)), over: make(chan struct{})}); !on.sites.Any() {
			return errors.New("name at least one site to pause")
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if on != nil && !h.keep {
		return errNotOn
	}
	switch {
	case on == nil:
		h.endHold()
	case h.hold == nil:
		h.hold = on
		h.paused.Store(true)
	default:
		h.hold.what, h.hold.lines, h.hold.sites = on.what, on.lines, on.sites
		for _, w := range h.held {
			if !on.holds(w.host, w.reply != nil) {
				w.take(Answer{}) // goes on as it is
			}
		}
	}
	h.wake()
	return nil
}

// endHold ends the holding, of all sites. h.mu is held.
func (h *Hub) endHold() {
	if h.hold != nil {
		close(h.hold.over)
		h.hold = nil
		h.paused.Store(false)
	}
}

// Holding returns the sites of Hold, and what of them waits.
func (h *Hub) Holding() (lines []string, what string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.holding()
}

func (h *Hub) holding() (lines []string, what string) {
	if h.hold == nil {
		return nil, ""
	}
	return h.hold.lines, h.hold.what
}

// Draft is the request of an event, to be edited: a held one's as it is about
// to be sent.
func (h *Hub) Draft(id uint64) (Draft, error) {
	ev, held, ok := h.drafted(id)
	switch {
	case !ok:
		return Draft{}, ErrGone
	case held != nil:
		return *held, nil
	}
	h.readRequest(&ev)
	d, err := ev.Draft()
	if d.BodyFormat == BodyProtobuf {
		h.isProto(id, protobuf.FormatOf(contentType(ev.ReqHeaders)))
	}
	return d, err
}

// drafted remembers the event for Origin. held is what waits of it.
func (h *Hub) drafted(id uint64) (ev Event, held *Draft, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.ring {
		if ev = h.ring[i].out(); ev.ID == id {
			h.from(&ev)
			if w := h.held[id]; w != nil && w.reply == nil {
				d := w.draft
				held = &d
			}
			return ev, held, true
		}
	}
	return Event{}, nil, false
}

// ErrGone: the event is no longer kept.
var ErrGone = errors.New("this is no longer kept")

// LetGo answers a held request. What cannot be sent is an error, and the
// request waits on.
func (h *Hub) LetGo(id uint64, a Answer) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	w := h.held[id]
	if w == nil || w.reply != nil {
		return errNotHeld
	}
	if d := a.Draft; d != nil && !a.Stop {
		r, err := d.request(context.Background(), w.proto)
		if err != nil {
			return err
		}
		if r.URL.Scheme != w.scheme || !sameSite(r.URL, w.to) {
			return errHeldSite
		}
		if w.draft.BodyState == BodyFixed && d.Body != "" {
			return errHeldBody
		}
	}
	if !w.take(a) {
		return errNotHeld
	}
	return nil
}

// take gives an answer to what waits; false: it has one.
func (w *heldMessage) take(a Answer) bool {
	select {
	case w.answer <- a:
		return true
	default:
		return false
	}
}

// ports are the usual ones.
var ports = map[string]string{"https": "443", "http": "80"}

func sameSite(u *url.URL, host string) bool {
	return strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.Trim(host, "[].")) && (u.Port() == "" || u.Port() == ports[u.Scheme])
}

// holds is the holding that a request to host is for, or its answer (nil:
// none).
func (h *Hub) holds(host string, answer bool) *holding {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hold == nil || !h.keep || !h.hold.holds(host, answer) {
		return nil
	}
	return h.hold
}

// wait adds a held message (false: it does not wait).
func (h *Hub) wait(on *holding, id uint64, w *heldMessage) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hold != on || !on.holds(w.host, w.reply != nil) || len(h.held) >= holdMax || !slices.ContainsFunc(h.ring, func(e Event) bool { return e.ID == id }) {
		// It may have been read for long before this. The last: cleared, so
		// nobody would see it.
		return false
	}
	if h.held == nil {
		h.held = map[uint64]*heldMessage{}
	}
	h.held[id] = w
	return true
}

// waited takes a message out again, with an answer that came at the last
// moment.
func (h *Hub) waited(id uint64) (a Answer, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	w := h.held[id]
	if w == nil {
		return a, false
	}
	delete(h.held, id)
	h.bodies -= w.size
	select {
	case a = <-w.answer:
		return a, true
	default:
		return a, false
	}
}

// roomFor takes n bytes for a body to be edited.
func (h *Hub) roomFor(n int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.bodies+n > max(holdBodies, 8*h.Replies) {
		return false
	}
	h.bodies += n
	return true
}

func (h *Hub) giveRoom(n int) {
	h.mu.Lock()
	h.bodies -= n
	h.mu.Unlock()
}

// Hold has a request that is about to be sent wait, if a viewer asked for
// that, and changes it as the person did. It comes after Request, which let
// it pass. stop: it is not to be sent. waited: some time has gone by.
func (x *Exchange) Hold(req *http.Request, host string) (stop, waited bool, err error) {
	h := x.o.Hub
	on := h.holds(host, false)
	if on == nil || !x.content || x.o.Again || x.reply != nil || req.Header.Get("Upgrade") != "" {
		return false, false, nil
	}
	w := &heldMessage{host: host, to: cmp.Or(x.Elsewhere(), host), answer: make(chan Answer, 1)}
	d := &w.draft
	d.Method, d.Headers = req.Method, []string{}
	u := *req.URL
	u.Scheme, u.Host = x.ev.scheme(), hostText(w.to)
	if x.led != nil {
		u.Scheme = "https"
	}
	w.scheme = u.Scheme
	d.URL = u.String()
	for _, l := range content.HeaderLines(req.Header) {
		if name, value, _ := strings.Cut(l, ": "); !notShown(name) && !(name == "user-agent" && value == "") {
			d.Headers = append(d.Headers, l)
		}
	}
	d.From = x.ev.ID
	if req.Body != nil && req.Body != http.NoBody && req.ContentLength != 0 {
		d.BodyState = BodyFixed
		if protobuf.FormatOf(req.Header.Get("Content-Type")) != protobuf.None {
			if d.Body, w.proto, w.size = x.readProto(req.Context(), &req.Body, req.Header, req.ContentLength, true); w.proto != protobuf.None {
				d.BodyState, d.BodyFormat = "", BodyProtobuf
				// The text is without it.
				d.Headers = slices.DeleteFunc(d.Headers, func(l string) bool { return strings.HasPrefix(l, "content-encoding: ") })
			}
		}
		// A length that is not known may be a stream, which waits for the
		// answer itself. (After a rule edited it, x.length is what it was.)
		if n := x.length; n > 0 && n <= holdBody && content.Text(req.Header) && h.roomFor(holdBody) {
			b, whole, rerr := readHeld(req)
			if rerr != nil {
				h.giveRoom(holdBody)
				return false, false, rerr
			}
			if whole && !utf8.Valid(b) { // a Draft would change it
				h.giveRoom(holdBody)
			} else if whole {
				d.Body, d.BodyState, w.size = string(b), "", len(b)
				h.giveRoom(holdBody - len(b))
			} else {
				h.giveRoom(holdBody)
			}
		}
	}
	if !h.wait(on, x.ev.ID, w) {
		h.giveRoom(w.size)
		return false, false, nil
	}
	x.heldAs(HeldWaiting, 0)
	a, long, err := x.await(req.Context(), on, w)
	switch {
	case err != nil: // the app went away
		x.heldAs("", long)
		return false, true, err
	case a.Stop:
		x.mu.Lock()
		x.ev.Blocked = content.Upload
		x.mu.Unlock()
		x.heldAs(HeldStopped, long)
		return true, true, nil
	case a.Draft == nil || !a.Draft.differs(d):
		x.heldAs(HeldSent, long)
		return false, true, nil
	}
	if err := x.edit(req, a.Draft, d, w.proto); err != nil {
		x.heldAs("", long)
		return false, true, err // LetGo has checked it
	}
	x.heldAs(HeldChanged, long)
	return false, true, nil
}

// readHeld reads a body that is to be edited. whole is false when it is longer
// than that; the request still sends all of it.
func readHeld(req *http.Request) (b []byte, whole bool, err error) {
	src := req.Body
	b, err = io.ReadAll(io.LimitReader(src, holdBody+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > holdBody {
		req.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(b), src), src}
		return nil, false, nil
	}
	_ = src.Close()
	req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
	return b, true, nil
}

// await waits for the person with a message that wait took, and takes it out
// again. long is how long that was.
func (x *Exchange) await(ctx context.Context, on *holding, w *heldMessage) (a Answer, long time.Duration, err error) {
	began := time.Now()
	a, answered, err := x.answer(ctx, on, w)
	if last, ok := x.o.Hub.waited(x.ev.ID); ok && !answered {
		a = last
	}
	return a, time.Since(began), err
}

// answer waits for the person. Without an answer the message goes on.
func (x *Exchange) answer(ctx context.Context, on *holding, w *heldMessage) (a Answer, ok bool, err error) {
	h := x.o.Hub
	look := time.NewTicker(holdLook)
	defer look.Stop()
	long := holdFor
	if w.draft.BodyState == BodyFixed || w.reply != nil && w.reply.BodyState == BodyFixed {
		long = holdUnread
	}
	end := time.NewTimer(long)
	defer end.Stop()
	for {
		select {
		case a = <-w.answer:
			return a, true, nil
		case <-on.over:
			return a, false, nil
		case <-ctx.Done():
			return a, false, ctx.Err()
		case <-end.C:
			if long != holdFor {
				return a, false, nil
			}
		case <-look.C:
			if h.Watching() {
				continue
			}
		}
		// Nobody is there.
		h.mu.Lock()
		if h.hold == on {
			h.endHold()
			h.wake()
		}
		h.mu.Unlock()
		return a, false, nil
	}
}

func (d *Draft) differs(from *Draft) bool {
	return d.Method != from.Method || d.URL != from.URL || d.Body != from.Body || !slices.Equal(d.Headers, from.Headers)
}

// edit makes req what the person wrote. was is what they were shown.
func (x *Exchange) edit(req *http.Request, d, was *Draft, f protobuf.Format) error {
	n, err := d.request(req.Context(), f)
	if err != nil {
		return err
	}
	for k, v := range req.Header {
		if notShown(k) && !strings.EqualFold(k, "content-length") {
			n.Header[k] = v
		}
	}
	// Protobuf that nobody changed goes as it came, compressed as it was.
	whole := was.BodyState != BodyFixed && (f == protobuf.None || d.Body != was.Body)
	if v := req.Header["Content-Encoding"]; f != protobuf.None && !whole && v != nil {
		n.Header["Content-Encoding"] = v
	}
	req.Method, req.Header = n.Method, n.Header
	req.URL.Path, req.URL.RawPath, req.URL.RawQuery, req.URL.ForceQuery = n.URL.Path, n.URL.RawPath, n.URL.RawQuery, n.URL.ForceQuery
	if whole {
		if f != protobuf.None {
			_ = req.Body.Close()
			req.Trailer = nil // its length is known now
			req.Header.Del("Content-Encoding")
		}
		req.Body, req.ContentLength = n.Body, n.ContentLength
		req.TransferEncoding, req.GetBody = nil, nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if d.URL != was.URL { // now it is asked for this; else see Request
		if x.path = req.URL.Path; x.path == "" {
			x.path = "/"
		}
		x.target, x.query = *req.URL, content.ParseQuery(req.URL.RawQuery)
	}
	// Of the headers only what the person changed: the rest may be what rules
	// made of them.
	before, after := byName(was.Headers), byName(d.Headers)
	for k := range before {
		if after[k] == nil {
			delete(x.sent, k)
		}
	}
	for k, v := range after {
		if !slices.Equal(before[k], v) {
			x.sent[k] = v
		}
	}
	x.method = req.Method // rules for the answer go by it
	x.ev.Edited = true
	b := x.was() // what the app sent, or what rules made of that is no longer known
	if m := shorten(req.Method, 32); m != x.ev.Method {
		b.Method, x.ev.Method = cmp.Or(b.Method, x.ev.Method), m
	}
	if p := shorten(req.URL.RequestURI(), pathMax); p != x.ev.Path || x.led != nil {
		b.Path, x.ev.Path = x.ev.Path, p
	}
	x.ev.Went = "" // Path is where it goes now
	if lines := content.HeaderLines(req.Header); b.ReqHeaders == nil && !slices.Equal(lines, x.ev.ReqHeaders) {
		b.ReqHeaders = append([]string{}, x.ev.ReqHeaders...)
	}
	x.ev.ReqHeaders = content.HeaderLines(req.Header)
	if b.ReqBody == nil && was.BodyState != BodyFixed && d.Body != was.Body {
		b.ReqBody = beforeBody(was.Body)
		b.ReqBody.Protobuf = f != protobuf.None
	}
	if whole {
		x.wrote(d.Body, f, true)
		x.ev.Sent = req.ContentLength
	}
	return nil
}

// byName are the headers of a draft.
func byName(lines []string) http.Header {
	h := http.Header{}
	for _, l := range lines {
		name, value, _ := strings.Cut(l, ":")
		h.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	return h
}

// wrote keeps the body of the request (sent) or of the answer that the person
// wrote, whatever its headers call it. x.mu is held.
func (x *Exchange) wrote(text string, f protobuf.Format, sent bool) {
	body, _ := bodyOf(text, f) // it was sent
	most := content.CaptureLimit
	if x.most != 0 {
		most = max(most, x.o.Hub.start)
	}
	cut := len(body) > most
	if cut {
		body = body[:most]
	}
	var data []byte
	if text = ""; f != protobuf.None {
		data = bytes.Clone(body)
	} else {
		text = strings.ToValidUTF8(string(body), "")
	}
	// What the store gets of the one before does not count.
	if sent {
		x.wroteBody, x.ev.ReqBody, x.ev.ReqData, x.ev.ReqCut = true, text, data, cut
	} else {
		x.wroteReply, x.ev.RespBody, x.ev.RespData, x.ev.RespCut = true, text, data, cut
	}
	x.none(len(body) == 0, sent)
	x.o.Hub.written(x.ev.ID, sent)
}

// heldAs tells the viewers what became of the request. How long it waited
// does not count as the site's time.
func (x *Exchange) heldAs(state string, long time.Duration) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.ev.Held = state
	x.held += long
	x.publishLocked(x.gen)
}
