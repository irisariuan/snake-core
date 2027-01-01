// Package inspect applies content rules to the HTTP messages of intercepted
// connections (it is the Exchange of package shared/mitm) and keeps the
// traffic for a live viewer, in memory only. Whose connection it is, which
// rules are for it and how a viewer is served are the caller's.
package inspect

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/websock"
	"github.com/irisariuan/snake-hiss/content"
)

// ErrBlocked ends a message a rule blocked.
var ErrBlocked = content.ErrBlocked

// Match is one rule's matches in one message.
type Match struct {
	Policy    string `json:"policy,omitempty"` // Options.Policy
	Rule      string `json:"rule"`
	Index     int    `json:"index"`
	Direction string `json:"direction"`
	Where     string `json:"where"`
	Action    string `json:"action"`
	Count     int    `json:"count"`
	// Problem is why an extension gave no answer, the last time.
	Problem string `json:"problem,omitempty"`
}

// Event is one request and its answer, for the live viewer.
type Event struct {
	ID uint64 `json:"id"`
	// Seq is larger the later the event changed (Hub.After).
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	// Whose connection it was: a program on this computer, or a device by
	// its address.
	App    any    `json:"app,omitempty"`
	Client string `json:"client,omitempty"`
	// Conn tells which requests came on one connection (0: not known).
	Conn uint64 `json:"conn,omitempty"`
	// Dst is the site's address, where that is what says the way there.
	Dst string `json:"dst,omitempty"`
	// Again: a person sent it (Hub.Send), not the app.
	Again bool `json:"again,omitempty"`
	// Held: it waited for a person (Exchange.Hold).
	Held string `json:"held,omitempty"`
	// HeldAnswer: its answer did (Exchange.holdReply).
	HeldAnswer string `json:"held_answer,omitempty"`
	// Scheme is "http" for a request without TLS ("": https).
	Scheme  string  `json:"scheme,omitempty"`
	Host    string  `json:"host"`
	Proto   string  `json:"proto"`
	Method  string  `json:"method"`
	Path    string  `json:"path"`
	Status  int     `json:"status,omitempty"`
	Sent    int64   `json:"sent"`     // body bytes sent
	Recv    int64   `json:"received"` // body bytes the site answered
	Millis  int64   `json:"ms"`
	Done    bool    `json:"done"`
	Blocked string  `json:"blocked,omitempty"` // "upload" or "download"
	Edited  bool    `json:"edited,omitempty"`
	Faked   bool    `json:"faked,omitempty"` // a rule answered, not the site
	Matches []Match `json:"matches,omitempty"`
	Error   string  `json:"error,omitempty"`
	// WebSocket: the connection was given to one. Sent and Recv are then the
	// bytes of its messages, and it is done when the connection ends.
	WebSocket   bool   `json:"websocket,omitempty"`
	MsgsSent    uint64 `json:"msgs_sent,omitempty"`
	MsgsRecv    uint64 `json:"msgs_received,omitempty"`
	MsgsBlocked uint64 `json:"msgs_blocked,omitempty"`
	// Stream: its answer comes, or came, bit by bit (content.Streams, or it
	// went on for streamAfter without saying how long it is). Until it is
	// Done, what is kept of it grows.
	Stream bool `json:"stream,omitempty"`
	// Messages are the newest ones, also of an event without HasContent:
	// contents may have been switched on later. A list leaves them out.
	Messages []Message `json:"messages,omitempty"`
	texts    int       // size of Messages
	// HasContent: the fields below were kept. A list leaves them out.
	HasContent  bool     `json:"has_content,omitempty"`
	ReqHeaders  []string `json:"req_headers,omitempty"`
	RespHeaders []string `json:"resp_headers,omitempty"`
	ReqBody     string   `json:"req_body,omitempty"`
	RespBody    string   `json:"resp_body,omitempty"`
	// Cut: the body above is only the start. More: because it is still coming,
	// and nothing that came by now is left out.
	ReqCut   bool `json:"req_cut,omitempty"`
	RespCut  bool `json:"resp_cut,omitempty"`
	ReqMore  bool `json:"req_more,omitempty"`
	RespMore bool `json:"resp_more,omitempty"`
	// The start of a body that is Protobuf (content.Protobuf), in place of the
	// text above.
	ReqData  []byte `json:"req_data,omitempty"`
	RespData []byte `json:"resp_data,omitempty"`
	// A body that is a picture (Hub.Pictures). Only the hub's events have
	// it, so that it counts there from the start.
	ReqImage  []byte `json:"-"`
	RespImage []byte `json:"-"`
	// The whole body, of any kind, if more than the start is kept
	// (Hub.KeepUpTo). Hub.Body reads it.
	ReqWhole  *Whole `json:"req_whole,omitempty"`
	RespWhole *Whole `json:"resp_whole,omitempty"`

	// Went is the address that was asked for in place of Path, where rules or
	// extensions changed it.
	Went string `json:"went,omitempty"`
	// To is the site that got the request in place of Host ("": Host did), a
	// name or an address (content.Rule.Site).
	To string `json:"to,omitempty"`
	// Compares: some of it was changed on its way, and what came is known
	// (Before, Went). A list says so too.
	Compares bool    `json:"compares,omitempty"`
	Before   *Before `json:"-"`

	// Browser: the browser's extension told of it, and nothing was seen on the
	// way: there are no contents and no sizes.
	Browser *Browser `json:"browser,omitempty"`

	way any // Origin.Way
	// The body that was passed on is known to be empty, though one came.
	reqNone, respNone bool
	freed             bool // Hub.free
}

// Browser is what only a browser knows of a request.
type Browser struct {
	Page string `json:"page,omitempty"` // the site of the page that asked
	Kind string `json:"kind,omitempty"` // "script", "image"…, in the browser's words
}

// Before is what came of a message that rules, extensions or a person
// changed: only what is not as in its Event any more, the rest is empty.
type Before struct {
	Method, Path string
	Status       int
	ReqHeaders   []string
	RespHeaders  []string
	ReqBody      *BeforeBody
	RespBody     *BeforeBody
}

// BeforeBody is the start of a body, without its encoding.
type BeforeBody struct {
	Text string
	Cut  bool // it was longer
	// Missing: there was one, but nobody read it.
	Missing bool
	// Protobuf: Text stands for it, as Draft.Body does.
	Protobuf bool
}

func beforeBody(text string) *BeforeBody {
	b := &BeforeBody{Text: text, Cut: len(text) > content.CaptureLimit}
	if b.Cut {
		b.Text = strings.Clone(text[:content.CaptureLimit])
	}
	return b
}

// bodyBefore is that of a body that extensions got; nil: they did not get it.
func bodyBefore(text *string) *BeforeBody {
	if text == nil {
		return &BeforeBody{Missing: true}
	}
	return beforeBody(*text)
}

func (b *Before) size() int {
	if b == nil {
		return 0
	}
	n := 0
	for _, l := range b.ReqHeaders {
		n += len(l)
	}
	for _, l := range b.RespHeaders {
		n += len(l)
	}
	for _, t := range []*BeforeBody{b.ReqBody, b.RespBody} {
		if t != nil {
			n += len(t.Text)
		}
	}
	return n
}

// Whole tells of a body that Hub.Body reads.
type Whole struct {
	Size int64 `json:"size"`
	Cut  bool  `json:"cut,omitempty"` // it was longer

	kept   *content.Kept
	memory int // of kept
}

// Options say what an Exchange is of and what is done with it.
type Options struct {
	Hub         *Hub // nil: nothing is kept or counted
	App         any  // Event.App
	Client      string
	Conn        uint64 // Event.Conn
	Dst         string // Event.Dst
	Again       bool   // Event.Again
	Way         any    // Origin.Way
	Host, Proto string
	Plain       bool // the app came without TLS (Event.Scheme)

	// Rules are the content rules for the connection; Policy names whose
	// they are.
	Rules  []*content.Rule
	Policy string
	// Now, if set, gives the Rules of now, for the messages of a WebSocket:
	// it can be open for hours.
	Now func() []*content.Rule
	// Route is called when a rule with the action content.Route matches,
	// once for each such rule. It must not use the Exchange.
	Route func()

	// Extensions asks those that Rules with the action content.Extension
	// name; nil: none gives an answer. Started is told which triggers one started for
	// the rules while it looked at a message; nil: they are lost.
	Extensions Extensions
	Started    func(extension string, all []extension.Start)

	// Decoder undoes more encodings than package content knows by itself.
	// AllEncodings leaves Accept-Encoding as it is; otherwise a site is
	// asked only for encodings that need no Decoder.
	Decoder      content.Decoder
	AllEncodings bool
}

// Exchange inspects one request and its answer.
type Exchange struct {
	o       Options
	content bool
	most    int64  // Hub.KeepUpTo, 0: only the start
	gen     uint64 // Hub.publish
	turn    uint64 // Store.Turn
	path    string // the request's path, as it was asked for
	length  int64  // of its body, as the app said
	held    time.Duration
	target  url.URL
	done    content.Done    // what is done once for the request
	ctx     context.Context // the request's
	method  string
	status  int             // the answer's (0: there is none)
	query   content.Query   // of target
	sent    http.Header     // the request's headers, before any rule
	got     http.Header     // the answer's
	sized   bool            // the request said how long its body is
	socket  bool            // the request asks for a WebSocket
	led     *content.Rule   // leads it to another site; nil: none does
	faked   bool            // the answer is a rule's own
	reply   *content.Answer // an extension's

	mu         sync.Mutex
	ev         Event
	told       bool // the hub has it
	msgs       uint64
	wroteBody  bool // the person wrote the request's body (wrote)
	wroteReply bool // and the answer's
	open       bool // Finish waits for finishHeld
	over       bool // and was called
	overErr    error
	up, down   *content.Plan // of the bodies that are coming, with contents
	cameUp     *BeforeBody   // what progress put in ev.Before
	cameDown   *BeforeBody
	tick       *time.Timer // progress; nil: nothing new came
	lost       bool        // the hub has it no more
	answerAt   time.Time   // when an answer of no known length began
}

const (
	// progressEvery is how often a body that is coming is shown anew.
	progressEvery = 500 * time.Millisecond
	// streamAfter is how long an answer of no known length goes on until it
	// counts as a stream.
	streamAfter = 3 * time.Second
)

// Begin starts an exchange.
func Begin(o Options) *Exchange {
	x := &Exchange{o: o, ctx: context.Background()}
	x.content, x.gen, x.turn = o.Hub.content()
	if x.content && o.Hub.store != nil {
		x.most = o.Hub.most.Load()
	}
	x.ev = Event{Time: time.Now(), App: o.App, Client: o.Client, Conn: o.Conn, Dst: o.Dst, Again: o.Again, Host: o.Host, Proto: o.Proto, HasContent: x.content, way: o.Way}
	if o.Plain {
		x.ev.Scheme = "http"
	}
	if o.Hub != nil {
		x.ev.ID = o.Hub.next()
	}
	return x
}

// was is what came, to be noted before it changes. x.mu is held.
func (x *Exchange) was() *Before {
	if x.ev.Before == nil {
		x.ev.Before = &Before{}
	}
	return x.ev.Before
}

// wasBody notes a body that is about to be changed, unless one was before.
func (x *Exchange) wasBody(b *BeforeBody, sent bool) {
	if !x.content {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	at, soFar := &x.was().RespBody, x.cameDown
	if sent {
		at, soFar = &x.was().ReqBody, x.cameUp
	}
	if *at == nil || *at == soFar {
		*at = b
	}
}

// coming has progress called soon, when more of a body came and somebody
// watches. x.mu is held.
func (x *Exchange) coming() {
	if x.tick != nil || x.lost || x.ev.Done || !x.o.Hub.Watching() {
		return
	}
	x.tick = time.AfterFunc(progressEvery, x.progress)
}

// progress shows what came of the bodies by now.
func (x *Exchange) progress() {
	x.mu.Lock()
	x.tick = nil
	has, keeps := x.o.Hub.has(x.ev.ID, x.gen)
	if x.lost = x.told && !has; x.lost || x.ev.Done {
		x.mu.Unlock()
		return
	}
	if !keeps { // contents were switched off: they go here too
		x.up, x.down, x.cameUp, x.cameDown = nil, nil, nil, nil
		x.ev.light()
		x.ev.ReqMore, x.ev.RespMore = false, false
	}
	up, down := x.up, x.down
	x.mu.Unlock()
	a, b := partOf(up), partOf(down)
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ev.Done {
		return
	}
	// One that ended meanwhile is there already.
	if up == nil || up != x.up || x.wroteBody {
		a = part{}
	}
	if down == nil || down != x.down || x.wroteReply {
		b = part{}
	}
	if a.text != "" {
		x.ev.ReqCut = true // what came by now is never all of it
		if up.Protobuf {
			x.ev.ReqData = []byte(a.text)
		} else {
			x.ev.ReqBody = wholeLetters(a.text)
		}
	}
	if b.text != "" {
		x.ev.RespCut = true
		if down.Protobuf {
			x.ev.RespData = []byte(b.text)
		} else {
			x.ev.RespBody = wholeLetters(b.text)
		}
	}
	if a.text != "" || a.whole != nil {
		x.ev.ReqMore = !a.cut
	}
	if b.text != "" || b.whole != nil {
		x.ev.RespMore = !b.cut
	}
	if a.came != nil {
		if w := x.was(); w.ReqBody == nil || w.ReqBody == x.cameUp {
			w.ReqBody, x.cameUp = a.came, a.came
		}
	}
	if b.came != nil {
		if w := x.was(); w.RespBody == nil || w.RespBody == x.cameDown {
			w.RespBody, x.cameDown = b.came, b.came
		}
	}
	if !x.answerAt.IsZero() && time.Since(x.answerAt) >= streamAfter {
		x.ev.Stream = true
	}
	x.publishLocked(x.gen)
	if !x.told {
		return
	}
	if a.whole != nil {
		x.o.Hub.whole(x.ev.ID, x.gen, a.whole, true)
	}
	if b.whole != nil {
		x.o.Hub.whole(x.ev.ID, x.gen, b.whole, false)
	}
}

// part is what there is of a body that is coming.
type part struct {
	text  string
	cut   bool // no more of it is taken
	whole *Whole
	came  *BeforeBody
}

func partOf(p *content.Plan) (a part) {
	if p == nil {
		return a
	}
	var k *content.Kept
	if a.text, a.cut, k = p.SoFar(); k != nil && !k.Gone() {
		if n, cut := k.Size(); n > 0 {
			a.cut, a.whole = cut, &Whole{Size: n, Cut: true, kept: k}
		}
	}
	if t, ok := p.CameSoFar(); ok && !p.Protobuf {
		a.came = &BeforeBody{Text: wholeLetters(t), Cut: true}
	}
	return a
}

// lines are a message's headers for the viewer, if a rule may change them.
func (x *Exchange) lines(h http.Header) []string {
	if !x.content || len(x.o.Rules) == 0 {
		return nil
	}
	return append([]string{}, content.HeaderLines(h)...)
}

func (x *Exchange) pick(host, direction, where string) []*content.Rule {
	if x.faked && direction == content.Download {
		return nil // it is what the person wrote already
	}
	return x.pickAt(host, direction, where, x.status)
}

// asked is what rules go by: the request as the app sent it, or a person who
// changed it, and the answer as it came to Response.
func (x *Exchange) asked(host string, status int) content.Request {
	return content.Request{Host: host, URL: &x.target, Done: &x.done, Path: x.path, Method: x.method, Query: x.query, Header: x.sent, Status: status, Answer: x.got}
}

func (x *Exchange) pickAt(host, direction, where string, status int) []*content.Rule {
	return content.Pick(x.o.Rules, x.asked(host, status), direction, where)
}

// byAnswer are the other rules that go by a header of the answer.
func (x *Exchange) byAnswer(host string) []*content.Rule {
	if !slices.ContainsFunc(x.o.Rules, func(r *content.Rule) bool { return r.AsksHeaders() }) {
		return nil
	}
	return slices.DeleteFunc(slices.Concat(x.pickAt(host, content.Download, content.Headers, content.AnyStatus), x.pickAt(host, content.Download, content.Whole, content.AnyStatus)),
		func(r *content.Rule) bool { return !r.AsksHeaders() || r.Action == content.Extension })
}

// hold waits as a slow: rule says, before a message is passed on, and returns
// it for the body; nil: there is none.
func (x *Exchange) hold(host, direction string, wait func(*content.Pace)) *content.Pace {
	r := content.Slows(x.pick(host, direction, content.Whole))
	if r == nil {
		return nil
	}
	x.hit(r)
	if r.Slow.Delay > 0 {
		x.publish() // it shows while it waits
		wait(r.Slow)
	}
	return r.Slow
}

func (x *Exchange) hit(r *content.Rule) {
	x.count(r)
	if r.Action == content.Block {
		x.mu.Lock()
		x.ev.Blocked = r.Direction
		x.mu.Unlock()
	}
}

// count is hit without saying that the request was blocked.
func (x *Exchange) count(r *content.Rule) {
	if r.Did != nil {
		r.Did()
	}
	if x.o.Hub != nil {
		x.o.Hub.count(r.Action)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	// The rules may be others than when a WebSocket was opened.
	for i := range x.ev.Matches {
		if m := &x.ev.Matches[i]; m.Index == r.Index && m.Direction == r.Direction && m.Rule == r.Label() && m.Action == r.Action {
			m.Count++
			return
		}
	}
	x.ev.Matches = append(x.ev.Matches, Match{Policy: x.o.Policy, Rule: r.Label(), Index: r.Index, Direction: r.Direction,
		Where: r.Where, Action: r.Action, Count: 1})
	switch r.Action {
	case content.Route:
		if x.o.Route != nil {
			x.o.Route()
		}
	case content.Replace, content.Append, content.Header:
		x.ev.Edited = true
	}
}

func (x *Exchange) publish() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.publishLocked(x.gen)
}

// publishLocked is publish with x.mu held, also while the hub takes the event:
// the ends of the upload and of the answer may come at once, and the hub has
// to get them in their order. news are messages that came when Hub.content
// said newsGen.
func (x *Exchange) publishLocked(newsGen uint64, news ...Message) {
	h := x.o.Hub
	if h == nil {
		return
	}
	ev, again := x.ev, x.told
	if !again && len(ev.Matches) == 0 && !ev.Again && !h.KeepAll && !h.Looks() {
		return // nobody asked for it
	}
	x.told = true
	ev.Matches = append([]Match(nil), ev.Matches...)
	ev.Messages = news
	if ev.Before != nil {
		b := *ev.Before // the hub's own: more may be noted
		ev.Before = &b
	}
	h.publish(ev, again, x.gen, newsGen)
}

// pathMax is how much of an address the viewer keeps: one can be as long as
// all the headers may be.
const pathMax = 4 << 10

func shorten(s string, most int) string {
	if len(s) <= most {
		return s
	}
	return strings.Clone(s[:most]) + "…"
}

// AcceptEncoding leaves the encodings of an Accept-Encoding header that a
// body can be matched in: those package content knows by itself. (Others
// need far more memory to undo, too much for a phone.)
func AcceptEncoding(values []string) string {
	var out []string
	for _, v := range strings.Split(strings.Join(values, ","), ",") {
		v = strings.TrimSpace(v)
		name, _, _ := strings.Cut(v, ";")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "gzip", "x-gzip", "deflate", "identity":
			out = append(out, v)
		}
	}
	if out == nil {
		return "identity"
	}
	return strings.Join(out, ", ")
}

// Request applies the upload rules to the request's address and headers.
// It may change req.URL's path and query and req.Header. blocked: answer
// it with Blocked and do not contact the site.
func (x *Exchange) Request(req *http.Request, host string) (blocked bool) {
	x.length = req.ContentLength
	x.mu.Lock()
	x.ev.Method = shorten(req.Method, 32)
	x.ev.Path = shorten(req.URL.RequestURI(), pathMax)
	// Rules with a path go by the path that was asked for, also after
	// a rule rewrote the address.
	x.path = req.URL.Path
	if x.path == "" {
		x.path = "/"
	}
	x.mu.Unlock()
	x.target, x.ctx, x.method = *req.URL, req.Context(), req.Method
	x.query, x.sent = content.ParseQuery(req.URL.RawQuery), req.Header.Clone()
	if v := x.sent["User-Agent"]; len(v) == 1 && v[0] == "" {
		delete(x.sent, "User-Agent") // httputil.ReverseProxy put it there
	}
	came := x.lines(req.Header)
	blocked = x.askRequest(req, host)
	x.length = req.ContentLength
	length, fields := req.ContentLength, false // as the app said
	x.sized = length >= 0
	if !blocked {
		x.led, blocked = content.EditURL(x.pick(host, content.Upload, content.URL), req.URL, host, x.hit)
	}
	if x.led != nil {
		content.Unasked(req.Method, req.Header)
		x.led.Depart(req.Header, host) // before the lines that set a header
	}
	blocked = blocked || content.EditHeaders(x.pick(host, content.Upload, content.Headers), req.Header, x.hit)
	x.mu.Lock()
	if blocked {
		x.ev.Blocked = content.Upload
	}
	if x.content {
		x.ev.ReqHeaders = content.HeaderLines(req.Header)
		if came != nil && !slices.Equal(came, x.ev.ReqHeaders) {
			x.was().ReqHeaders = came
		}
		if m := shorten(req.Method, 32); m != x.ev.Method {
			x.was().Method, x.ev.Method = x.ev.Method, m
		}
	}
	if went := shorten(req.URL.RequestURI(), pathMax); went != x.ev.Path || x.led != nil {
		x.ev.Went = went
	}
	x.ev.To = x.Elsewhere()
	x.mu.Unlock()
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header["User-Agent"] = []string{""} // or net/http puts its own there
	}
	if v := req.Header.Values("Accept-Encoding"); len(v) > 0 && !blocked && !x.o.AllEncodings && (x.content || len(x.o.Rules) > 0) {
		req.Header.Set("Accept-Encoding", AcceptEncoding(v))
	}
	x.socket = websock.Offer(req.Header)
	if !blocked {
		rules := slices.Concat(x.pickAt(host, content.Download, content.Body, content.AnyStatus), x.ready(host), x.byAnswer(host))
		if x.holdsReply(host) != nil { // which is to be seen whole, as by an extension
			rules = append(rules, &content.Rule{Action: content.Extension})
		}
		content.Ask(rules, req)
	}
	if blocked && req.Body != nil && req.Body != http.NoBody {
		x.keepBlocked(&req.Body, req.Header, true)
	}
	if !blocked && req.Body != nil && req.Body != http.NoBody {
		rules := x.pick(host, content.Upload, content.Body)
		fields = slices.ContainsFunc(rules, func(r *content.Rule) bool { return r.Field != nil })
		if p := x.plan(rules, req.Header); p != nil {
			enc := req.Header.Get("Content-Encoding")
			p.Length = req.ContentLength
			if p.Edits {
				req.Header.Del("Content-Encoding")
				req.Header.Del("Content-Length")
				req.Header.Del("Content-MD5")
				req.Header.Del("Digest")
				req.ContentLength = -1
			}
			if x.content {
				x.mu.Lock()
				x.up = p
				x.mu.Unlock()
			}
			req.Body = p.Wrap(&countBody{rc: req.Body, n: &x.ev.Sent, mu: &x.mu, more: x.coming}, enc, func() { x.keep(p, true) })
		} else {
			req.Body = &countBody{rc: req.Body, n: &x.ev.Sent, mu: &x.mu, more: x.coming}
		}
	}
	x.publish()
	if !blocked {
		if p := x.hold(host, content.Upload, func(p *content.Pace) {
			// Not begun early are a long body, and one with a rule for a
			// field: it would hold its part of the shared room all the while.
			// The round trip fails when the app has gone.
			if length > content.EarlyBody || fields {
				_ = p.Wait(x.ctx)
			} else {
				req.Body, _ = p.Early(x.ctx, req.Body)
			}
		}); p != nil {
			req.Body = p.Body(x.ctx, req.Body)
		}
	}
	return blocked
}

// Elsewhere is the site that a rule leads the request to, after Request let it
// through; "": the site it was made for.
func (x *Exchange) Elsewhere() string {
	if x.led == nil {
		return ""
	}
	return x.led.Site
}

// Fake answers a request, which went through Request, if a rule says so: the
// site is not to get it. It waits as long as the rule says. nil: none does.
// ErrBlocked: a rule blocks the request's body. The answer goes through
// Response as one of the site does.
func (x *Exchange) Fake(req *http.Request, host string) (*http.Response, error) {
	a := x.reply
	if a == nil {
		r, err := content.FakeFor(x.o.Rules, req, x.asked(host, 0), x.sized)
		if r == nil || err != nil {
			return nil, err
		}
		x.hit(r)
		a = r.Fake
	}
	x.faked = true
	x.mu.Lock()
	x.ev.Faked = true
	x.mu.Unlock()
	x.publish()
	if req.Body != nil && x.sized { // else it may go on until it is answered
		// The rest is read as the site would, above all for the viewer.
		_, err := io.Copy(io.Discard, io.LimitReader(req.Body, content.ScanLimit))
		_ = req.Body.Close()
		if errors.Is(err, ErrBlocked) {
			return nil, err
		}
	}
	if err := a.Wait(req.Context()); err != nil {
		return nil, err
	}
	return a.Response(req, host, &x.target), nil
}

// Response applies the download rules to the answer's headers and wraps
// its body, and has the answer wait if a viewer asked for that. blocked: do not
// pass the answer on.
func (x *Exchange) Response(resp *http.Response, host string) (blocked bool) {
	var on *holding
	if resp.StatusCode >= 200 && !x.faked {
		on = x.holdsReply(host)
	}
	if on != nil {
		x.mu.Lock()
		x.open = true // reading its body does not end it
		x.mu.Unlock()
		defer x.finishHeld()
	}
	pace, blocked := x.answered(resp, host)
	if !blocked && on != nil {
		blocked = x.holdReply(resp, host, on)
	}
	if !blocked && pace != nil {
		resp.Body = pace.Body(x.ctx, resp.Body)
	}
	return blocked
}

// answered is Response up to where the answer may wait. pace is what its body
// is to go at.
func (x *Exchange) answered(resp *http.Response, host string) (pace *content.Pace, blocked bool) {
	x.status, x.got = resp.StatusCode, resp.Header.Clone()
	came := x.lines(resp.Header)
	if x.led != nil && !x.faked {
		x.led.Arrive(resp.Header, resp.Request.URL, x.ev.scheme(), host)
	}
	blocked = x.askAnswer(resp, host) || content.Blocks(x.pick(host, content.Download, content.Whole), x.hit) ||
		content.EditHeaders(x.pick(host, content.Download, content.Headers), resp.Header, x.hit)
	x.mu.Lock()
	x.ev.Status = resp.StatusCode
	if blocked {
		x.ev.Blocked = content.Download
	}
	if x.content {
		x.ev.RespHeaders = content.HeaderLines(resp.Header)
		if came != nil && !slices.Equal(came, x.ev.RespHeaders) {
			x.was().RespHeaders = came
		}
		if resp.StatusCode != x.status {
			x.was().Status = x.status
		}
	}
	x.mu.Unlock()
	if blocked {
		// After a switch of protocols the body is the connection itself.
		if resp.StatusCode == http.StatusSwitchingProtocols || resp.Body == nil || resp.Body == http.NoBody || !x.keepBlocked(&resp.Body, resp.Header, false) {
			x.Finish(nil)
		}
		return nil, true
	}
	// A WebSocket waits with its answer; there is no speed for its messages.
	pace = x.hold(host, content.Download, func(p *content.Pace) { _ = p.Wait(x.ctx) })
	if site, ok := resp.Body.(io.ReadWriteCloser); ok && x.socket && websock.Is(resp) {
		resp.Body = x.messages(site, host)
		return nil, false
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		pace = nil
	}
	// Any other switch of protocols is relayed as bytes afterwards.
	if resp.StatusCode == http.StatusSwitchingProtocols || resp.Body == nil || resp.Body == http.NoBody {
		x.Finish(nil)
		return pace, false
	}
	body := &countBody{rc: resp.Body, n: &x.ev.Recv, mu: &x.mu, more: x.coming}
	rules := x.pick(host, content.Download, content.Body)
	p := x.plan(rules, resp.Header)
	x.mu.Lock()
	if x.content {
		x.down = p
	}
	x.ev.Stream = content.Streams(resp.Header.Get("Content-Type"))
	if resp.ContentLength < 0 {
		x.answerAt = time.Now()
	}
	x.publishLocked(x.gen) // the body may go on for long, or not begin for long
	x.mu.Unlock()
	if p != nil {
		enc := resp.Header.Get("Content-Encoding")
		p.Length = resp.ContentLength
		if p.Edits {
			p.Headers(resp.Header)
			resp.ContentLength = -1
			resp.Uncompressed = false
		}
		resp.Body = p.Wrap(body, enc, func() {
			x.keep(p, false)
			x.Finish(nil)
		})
		return pace, false
	}
	body.end = func(err error) { x.Finish(nil) }
	resp.Body = body
	return pace, false
}

// keepBlocked wraps the body of a blocked message so that who reads it (see
// Taken) keeps its start for the viewer. false: there is nothing to keep. An
// answer's body also ends the exchange.
func (x *Exchange) keepBlocked(body *io.ReadCloser, h http.Header, sent bool) bool {
	p := x.plan(nil, h)
	if p == nil {
		return false
	}
	n := &x.ev.Recv
	if sent {
		n = new(int64) // none of it reaches the site
	}
	*body = &Taken{most: p.Most(), ReadCloser: p.Wrap(&countBody{rc: *body, n: n, mu: &x.mu}, h.Get("Content-Encoding"), func() {
		x.keep(p, sent)
		if !sent {
			x.Finish(nil)
		}
	})}
	return true
}

// Taken is the body of a blocked message that the viewer is to show.
type Taken struct {
	io.ReadCloser
	most int64
}

// Take reads what is kept of it. The caller limits how long that takes, and
// closes the body.
func (t *Taken) Take() { _, _ = io.CopyN(io.Discard, t.ReadCloser, t.most) }

// plan is what is done with a body: the rules, and what is kept for the
// viewer. nil: it passes as it is.
func (x *Exchange) plan(rules []*content.Rule, h http.Header) *content.Plan {
	p := content.NewPlan(rules, h, x.content, x.o.Decoder, x.hit)
	switch {
	case !x.content:
	case x.most == 0:
		if p == nil {
			if content.Protobuf(h.Get("Content-Type")) {
				if p = content.NewCopy(h, x.o.Decoder); p != nil {
					p.Protobuf = true
				}
			} else {
				p = content.NewPicture(h, &x.o.Hub.room, x.o.Decoder)
			}
		}
	default:
		if p == nil {
			p = content.NewCopy(h, x.o.Decoder)
		}
		if p != nil {
			p.KeepIn(x.o.Hub.store, x.most, x.turn)
		}
	}
	if p != nil && x.o.Hub != nil && x.o.Hub.Streams > 0 {
		p.LimitStream(x.o.Hub.Streams)
	}
	return p
}

// keep takes what a plan kept, at the end of the body.
func (x *Exchange) keep(p *content.Plan, sent bool) {
	x.mu.Lock()
	if sent { // progress leaves it alone from here on
		if x.ev.ReqMore {
			defer x.publish() // that it is over: the answer may take long
		}
		x.up, x.ev.ReqMore = nil, false
	} else {
		x.down, x.ev.RespMore = nil, false
	}
	x.mu.Unlock()
	cut := p.Cut() || !p.Whole()
	if b, cut, ok := p.Came(); ok {
		was := &BeforeBody{Text: b, Cut: cut}
		if p.Protobuf {
			was = x.protoCame([]byte(b), cut, sent)
		}
		x.wasBody(was, sent)
	}
	if k := p.Kept(); k != nil {
		x.tell()
		k.Done(func(n int64, more bool) {
			x.mu.Lock()
			defer x.mu.Unlock()
			if n == 0 {
				if x.o.Hub != nil {
					x.o.Hub.written(x.ev.ID, sent) // the disk lost what progress showed
				}
				k.Remove()
				if !cut && !more && x.ev.Before != nil {
					x.none(true, sent)
					x.publishLocked(x.gen)
				}
				return
			}
			if sent && x.wroteBody || !sent && x.wroteReply {
				k.Remove()
				return
			}
			x.o.Hub.whole(x.ev.ID, x.gen, &Whole{Size: n, Cut: cut || more, kept: k}, sent)
		})
		return
	}
	if b := p.Picture(); len(b) > 0 {
		x.tell()
		x.o.Hub.picture(x.ev.ID, x.gen, b, sent)
	}
	if b, ok := p.Captured(); ok {
		x.mu.Lock()
		switch {
		case sent && p.Protobuf:
			x.ev.ReqData, x.ev.ReqCut = []byte(b), cut
		case sent:
			x.ev.ReqBody, x.ev.ReqCut = b, cut
		case p.Protobuf:
			x.ev.RespData, x.ev.RespCut = []byte(b), cut
		default:
			x.ev.RespBody, x.ev.RespCut = b, cut
		}
		x.none(b == "" && !cut, sent)
		x.mu.Unlock()
	}
}

// none notes whether nothing was passed on of a body. x.mu is held.
func (x *Exchange) none(is, sent bool) {
	if sent {
		x.ev.reqNone = is
	} else {
		x.ev.respNone = is
	}
}

// tell gives the hub the exchange if it does not have it yet: nobody watched
// when it began. (A body sent while nobody watches is not kept.)
func (x *Exchange) tell() {
	x.mu.Lock()
	first := !x.told && !x.ev.Done // not one that ended unseen
	x.mu.Unlock()
	if first {
		x.publish()
	}
}

// Finish ends the exchange (once).
func (x *Exchange) Finish(err error) {
	x.mu.Lock()
	if x.ev.Done {
		x.mu.Unlock()
		return
	}
	if x.open {
		if !x.over || err != nil {
			x.over, x.overErr = true, err
		}
		x.mu.Unlock()
		return
	}
	x.ev.Done, x.ev.ReqMore, x.ev.RespMore = true, false, false
	if x.tick != nil {
		x.tick.Stop()
	}
	x.ev.Millis = (time.Since(x.ev.Time) - x.held).Milliseconds()
	if err != nil {
		x.ev.Error = err.Error()
	}
	x.publishLocked(x.gen)
	x.mu.Unlock()
}

// countBody counts a body's bytes and reports its end.
type countBody struct {
	rc interface {
		Read([]byte) (int, error)
		Close() error
	}
	n     *int64
	mu    *sync.Mutex
	more  func() // called with mu held when some came; may be nil
	end   func(error)
	ended sync.Once
}

func (c *countBody) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.mu.Lock()
		*c.n += int64(n)
		if c.more != nil {
			c.more()
		}
		c.mu.Unlock()
	}
	if err != nil {
		c.finish(err)
	}
	return n, err
}

func (c *countBody) finish(err error) {
	c.ended.Do(func() {
		if c.end != nil {
			c.end(err)
		}
	})
}

func (c *countBody) Close() error {
	err := c.rc.Close()
	c.finish(nil)
	return err
}
