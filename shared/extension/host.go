package extension

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/protobuf"
)

const (
	// After failures failures in a row an extension pauses for pause.
	failures = 3
	pause    = time.Minute
	// logLines and logWidth are what is kept of an extension's log, in
	// memory only.
	logLines = 200
	logWidth = 2000
	// wordLimit is the longest word function connection can answer with.
	wordLimit = 64
)

// Source is an extension as the settings have it.
type Source struct {
	Name string
	Code string
	// Allowed: the user of this device has said yes to this very code.
	Allowed bool
	// Watch: it runs, but nothing comes of what it answers (watch.go).
	Watch bool
	// Open are the doors (Wish.Door) that the user opened for this code. Those
	// that the code does not ask for count for nothing.
	Open []string
	// Told is what the user was told that it could know when they opened its
	// network. The network closes when it could know more.
	Told []Mark
	// Functions are those the code has, as Check gave them; nil if not known.
	Functions []string
}

// Line is a line of an extension's log.
type Line struct {
	Time    time.Time `json:"time"`
	Text    string    `json:"text"`
	Problem bool      `json:"problem,omitempty"` // why it gave no answer
	// Would: what one that watches would have done, in Snake's words.
	Would bool `json:"would,omitempty"`
}

// State is how an extension does.
type State struct {
	// Paused is until when it, or a function that it declares, is not asked, zero if it is.
	Paused time.Time `json:"paused,omitzero"`
	// Problem is why its last answer is missing, "" if it is not.
	Problem string `json:"problem,omitempty"`
}

// Host knows the extensions of the settings and asks them. Its methods can
// be called by several goroutines at once, but not under a lock that others
// need: an answer can take as long as the limits say.
//
// Every method that asks gives back an error if there is no answer (an
// *Error, see Kind). The caller then takes the more protected way.
type Host struct {
	engine Engine
	limits Limits
	// paused is told when an extension begins to pause, once until it
	// answers again.
	paused func(name string, problem error)
	now    func() time.Time
	zone   atomic.Pointer[time.Location] // SetZone

	bodies *Room

	mu   sync.Mutex
	last uint64 // the last known.id
	have map[string]*known
	doing
}

type known struct {
	Source
	id  uint64 // for the engine; 0 while it is not allowed
	log []Line
	// lacks are the functions that its code does not have (NoFunction).
	lacks map[string]bool
	// of has one for messages, one for connections, as they run apart, and
	// one for what nobody waits for: that must not stop the others.
	of [3]health
	// each is for the functions that the code declares, each by itself: one
	// that works must not hide that another one hangs each time.
	each map[string]*health
	doors
}

type health struct {
	failed  int
	death   uint64 // the last end of an engine that was counted
	told    bool
	until   time.Time
	problem string
}

// NewHost makes a Host. paused can be nil; it must not call the Host.
func NewHost(engine Engine, limits Limits, paused func(name string, problem error)) *Host {
	h := &Host{engine: engine, limits: limits, bodies: NewRoom(limits.Bodies), paused: paused, now: time.Now, have: map[string]*known{}}
	h.doing = doing{stores: newStores(limits), marks: map[string]Marks{}, fetched: map[string]time.Time{}, gone: map[uint64]*ghost{}}
	h.stores.now = func() time.Time { return h.now() }
	engine.from(behind{h.stores, h})
	return h
}

// SetZone says in which time zone the device is, for the time that extensions are
// told. Before that it is what Go found at the start: on phones that is UTC.
func (h *Host) SetZone(z *time.Location) { h.zone.Store(z) }

// Here is a time on the device's clock.
func (h *Host) Here(t time.Time) time.Time {
	if z := h.zone.Load(); z != nil {
		return t.In(z)
	}
	return t.Local()
}

// Set takes the extensions of the settings. One whose code and doors are as
// before goes on with its log and its notes. One that is gone, or not allowed any
// more, answers nothing from now on, also not a question that is on its way.
func (h *Host) Set(all []Source) {
	h.mu.Lock()
	defer h.mu.Unlock()
	next := map[string]*known{}
	for _, s := range all {
		key := match.ExtensionKey(s.Name)
		if next[key] != nil {
			continue // the settings allow a name once
		}
		k := h.have[key]
		if k == nil || k.Code != s.Code {
			k = &known{lacks: map[string]bool{}, each: map[string]*health{}}
			k.wishes, _ = Wishes(s.Code)
			k.declares, _ = Declares(s.Code)
		}
		if h.have[key] != nil && opens(k.Open, s.Open) {
			h.refetch(k)
		}
		if k.id != 0 && (!s.Allowed || k.Watch != s.Watch || !slices.Equal(k.Open, s.Open)) {
			h.shut(k)
		}
		k.Source = s
		if s.Allowed && k.id == 0 {
			h.last++
			k.id = h.last
			h.reopen(k)
			h.engine.open(k.id, s.Code, k.access)
		}
		next[key] = k
	}
	for key, old := range h.have {
		if next[key] != old && old.id != 0 {
			h.shut(old)
		}
	}
	h.foresee(next)
	h.have = next
	h.plan()
}

// Close ends the engine, and what is on its way for extensions.
func (h *Host) Close() {
	h.mu.Lock()
	h.carrier = nil
	h.plan()
	for _, k := range h.have {
		if k.end != nil {
			k.end()
		}
	}
	h.mu.Unlock()
	h.engine.Close()
}

// Log is what an extension wrote, and why answers of it are missing.
func (h *Host) Log(name string) []Line {
	h.mu.Lock()
	defer h.mu.Unlock()
	if k := h.have[match.ExtensionKey(name)]; k != nil {
		return append([]Line{}, k.log...)
	}
	return []Line{}
}

// ClearLog empties the log.
func (h *Host) ClearLog(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if k := h.have[match.ExtensionKey(name)]; k != nil {
		k.log = nil
	}
}

// State says how an extension does.
func (h *Host) State(name string) State {
	h.mu.Lock()
	defer h.mu.Unlock()
	var s State
	k := h.have[match.ExtensionKey(name)]
	if k == nil {
		return s
	}
	all := []*health{&k.of[0], &k.of[1], &k.of[2]}
	for _, name := range slices.Sorted(maps.Keys(k.each)) {
		all = append(all, k.each[name])
	}
	for _, one := range all {
		if one.until.After(h.now()) && one.until.After(s.Paused) {
			s.Paused = one.until
		}
		if one.problem != "" {
			s.Problem = one.problem
		}
	}
	return s
}

// Connection asks function connection of an extension about a connection.
func (h *Host) Connection(name string, c Connection) (Verdict, error) {
	return h.connection(name, c, true)
}

// Look is Connection for one that is not there, to say what would become of
// it: it leaves nothing in the log and does not count as a failure, and nothing
// comes of what the script wants to have done.
func (h *Host) Look(name string, c Connection) (Verdict, error) { return h.connection(name, c, false) }

func (h *Host) connection(name string, c Connection, counts bool) (Verdict, error) {
	var v Verdict
	if h.zone.Load() != nil {
		c.At(h.Here(h.now()))
	}
	q := connectionQuestion(c)
	q.Dry = !counts
	watched, err := h.ask(name, 0, q, counts, func(r reply, watches bool) (e *Error) {
		if v, e = readVerdict(r); e == nil && counts {
			v.Starts = h.started(name, r, watches)
		}
		return e
	})
	if watched {
		if err == nil && counts {
			if what := wouldDecide(c, v); what != "" {
				h.would(name, what)
			}
		}
		return Verdict{}, nil // also if it failed: else that would change something
	}
	if err != nil {
		v = Verdict{}
	}
	return v, err
}

// Request asks function request of an extension about a request before it
// goes to the site. The names of m's headers are in lower case. Texts that
// are not UTF-8 reach the script with U+FFFD in place of what is wrong, so
// the caller compares with Clean(m) to see what the script changed.
func (h *Host) Request(name string, m Message) (Change, error) { return h.message(name, OnRequest, m) }

// Answer asks function answer about the answer of a site, before it goes to
// the app. m has the address and the method of its request.
func (h *Host) Answer(name string, m Message) (Change, error) { return h.message(name, OnAnswer, m) }

// Ready says why an extension would not even be asked such a question now, as
// Request or Answer would (nil: it is asked). It counts as no failure.
func (h *Host) Ready(name, function string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := h.have[match.ExtensionKey(name)]
	if err := h.asks(k, question{Function: function}); err != nil {
		return err
	}
	return nil
}

func (k *known) healthOf(q question) *health {
	if q.Function != OnCall {
		return &k.of[healthOf(q.Function)]
	}
	if k.each[q.declared] == nil {
		k.each[q.declared] = &health{}
	}
	return k.each[q.declared]
}

// healthOf is the place of a function in known.of.
func healthOf(function string) int {
	if event(function) {
		return 2
	}
	return kindOf(function)
}

// Bodies is how long a body may be that an extension is given, and the room
// for all that are looked at at once.
func (h *Host) Bodies() (most int, room *Room) { return h.limits.Body, h.bodies }

func (h *Host) message(name, function string, m Message) (Change, error) {
	m = h.limits.fit(m)
	var c Change
	watched, err := h.ask(name, 0, messageQuestion(function, m), true, func(r reply, watches bool) (e *Error) {
		if c, e = readChange(function, m, r); e == nil && !watches {
			e = h.changed(name, m, c)
		}
		if e == nil {
			c.Starts = h.started(name, r, watches)
		}
		return e
	})
	if watched {
		if err == nil {
			if what := wouldChange(function, m, c); what != "" {
				h.would(name, what)
			}
		}
		m.Body = nil // it stays
		return Change{Message: m, Failed: err != nil}, nil
	}
	if err != nil {
		c = Change{}
	}
	return c, err
}

// WebSocket asks function websocket about a message of a WebSocket, before it
// goes on.
func (h *Host) WebSocket(name string, m SocketMessage) (SocketChange, error) {
	m = h.limits.fitSocket(m)
	var c SocketChange
	watched, err := h.ask(name, 0, socketQuestion(m), true, func(r reply, watches bool) (e *Error) {
		if c, e = readSocket(m, r); e == nil && (c.Block || c.Text != nil) && !watches {
			e = h.wrote(name)
		}
		if e == nil {
			c.Starts = h.started(name, r, watches)
		}
		return e
	})
	if watched {
		if err == nil {
			if what := wouldTouch(m, c); what != "" {
				h.would(name, what)
			}
		}
		return SocketChange{Failed: err != nil}, nil
	}
	if err != nil {
		c = SocketChange{}
	}
	return c, err
}

func (l Limits) fitSocket(m SocketMessage) SocketMessage {
	m.URL = strings.ToValidUTF8(m.URL, "\uFFFD")
	if m.Text != nil && (len(*m.Text) > l.Body || !utf8.ValidString(*m.Text)) {
		m.Text = nil
	}
	if m.Protobuf != nil && len(*m.Protobuf) > l.Body {
		m.Protobuf = nil
	}
	return m
}

// alsoMost is the longest Protobuf that a script gets besides a text.
const alsoMost = 64 << 10

func socketQuestion(m SocketMessage) question {
	head := struct {
		SocketMessage
		Protobuf bool    `json:"protobuf,omitempty"` // it is the body
		Also     *string `json:"also,omitempty"`
	}{SocketMessage: m}
	body := m.Text
	switch p := m.Protobuf; {
	case p == nil:
	case body == nil:
		head.Protobuf, body = true, p
	case len(encode(p)) <= alsoMost: // a sign can take six bytes there
		head.Also = p
	}
	return question{Function: OnWebSocket, Head: encode(head), Body: body}
}

func readSocket(m SocketMessage, r reply) (SocketChange, *Error) {
	var g given
	switch {
	case len(r.Head) > headLimit || json.Unmarshal(r.Head, &g) != nil:
		return SocketChange{}, crashed()
	case g.Block:
		return SocketChange{Block: true}, nil
	case g.Same:
		return SocketChange{}, nil
	case r.Body == nil || m.Text == nil && m.Protobuf == nil:
		return SocketChange{}, crashed() // prelude.js and script.go never say this
	}
	text := strings.ToValidUTF8(*r.Body, "\uFFFD")
	f := protobuf.None
	if g.Protobuf {
		f = protobuf.Message
	}
	b, err := packed(f, text)
	return SocketChange{Text: &text, Data: b, Protobuf: g.Protobuf}, err
}

// Trial is what came of a look at code that is not in use.
type Trial struct {
	Info       Info
	Connection Verdict
	Message    Change
	Log        []string
	// Err is why there is no answer; Info is set if the code itself runs.
	Err *Error
}

// Check runs the code once, without its functions, for the editor.
func (h *Host) Check(code string) Trial {
	r := h.once(code, question{})
	t := Trial{Info: Info{Functions: []string{}}, Log: r.Log}
	if r.Err != nil {
		t.Err = clean(r.Err)
		return t
	}
	var info Info
	if json.Unmarshal(r.Head, &info) != nil {
		t.Err = crashed()
		return t
	}
	for _, f := range info.Functions {
		if slices.Contains(functions, f) {
			t.Info.Functions = append(t.Info.Functions, f)
		}
	}
	t.Info.Wishes, _ = Wishes(code)
	return t
}

func (h *Host) try(code string, q question) reply {
	if err := tooLarge(q); err != nil {
		return reply{Err: err}
	}
	r := h.once(code, q)
	r.Log = append(r.Log, r.Lost.texts()...)
	return r
}

// once asks code that is not in use. What is too long for any script does not
// go to the engine, which others use too.
func (h *Host) once(code string, q question) reply {
	if err := tooLong(code); err != nil {
		return reply{Err: err}
	}
	return h.engine.ask(job{Code: code, Once: true, question: q})
}

// TryConnection asks code that is not in use about a connection.
func (h *Host) TryConnection(code string, c Connection) Trial {
	r := h.try(code, connectionQuestion(c))
	t := Trial{Log: r.Log}
	if r.Err != nil {
		t.Err = clean(r.Err)
	} else {
		t.Connection, t.Err = readVerdict(r)
	}
	return t
}

// TryMessage asks function request or answer of code that is not in use.
func (h *Host) TryMessage(code, function string, m Message) Trial {
	m = h.limits.fit(m)
	r := h.try(code, messageQuestion(function, m))
	t := Trial{Log: r.Log}
	if r.Err != nil {
		t.Err = clean(r.Err)
	} else {
		t.Message, t.Err = readChange(function, m, r)
	}
	return t
}

// ask asks an extension of the settings and keeps count of its failures, if it
// counts. only is the known.id it is for, 0 for any. watched: it only watched
// when it was asked, which read gets too.
func (h *Host) ask(name string, only uint64, q question, counts bool, read func(r reply, watched bool) *Error) (watched bool, _ error) {
	h.mu.Lock()
	k := h.have[match.ExtensionKey(name)]
	watched = k != nil && k.watching()
	if err := h.asks(k, q); err != nil {
		h.mu.Unlock()
		return watched, err
	}
	id := k.id
	if only != 0 && id != only {
		h.mu.Unlock()
		return watched, missing().Err
	}
	h.tells(k, q.Function)
	h.mu.Unlock()
	if err := tooLarge(q); err != nil {
		return watched, err
	}

	r := h.engine.ask(job{ID: id, question: q})
	err := r.Err
	if err != nil {
		err = clean(err)
	} else {
		err = read(r, watched)
	}
	if err != nil && q.Function == OnCall && err.Kind != NoFunction {
		named := *err
		named.Message = short(q.declared + ": " + err.Message)
		err = &named
	}

	h.mu.Lock()
	if h.have[match.ExtensionKey(name)] != k || k.id != id {
		h.mu.Unlock()
		return watched, missing().Err // taken away meanwhile
	}
	tell := counts && h.count(k, q.Function, k.healthOf(q), r, err)
	h.mu.Unlock()
	if tell && h.paused != nil {
		h.paused(name, err)
	}
	if err != nil {
		return watched, err
	}
	return watched, nil
}

// tooLarge: the headers are more than a script is given. Half of headLimit
// leaves room for what it adds.
func tooLarge(q question) *Error {
	if len(q.Head) > headLimit/2 {
		if q.Function == OnCall {
			return &Error{Kind: Large, Message: "the rule gives it more text than a function can get"}
		}
		return &Error{Kind: Large, Message: "the message has too many headers for an extension"}
	}
	return nil
}

// asks says why k is not asked, or nil.
func (h *Host) asks(k *known, q question) *Error {
	function := q.Function
	switch {
	case k == nil:
		return missing().Err
	case k.id == 0:
		return &Error{Kind: NotAllowed, Message: "it is not allowed on this device yet"}
	case k.healthOf(q).until.After(h.now()):
		return &Error{Kind: Paused, Message: "it is paused, as it failed several times"}
	case k.lacks[function], changes([]string{function}) && len(k.Functions) > 0 && !slices.Contains(k.Functions, function):
		return noFunction(function)
	case changes([]string{function}) && !k.Watch && !k.passes():
		return tooKnowing()
	}
	return nil
}

// count notes what came of a question, and reports whether that is the
// beginning of a pause to tell.
func (h *Host) count(k *known, function string, one *health, r reply, err *Error) (tell bool) {
	now := h.now()
	for _, l := range r.Log {
		k.write(Line{Time: now, Text: l})
	}
	if err == nil {
		*one = health{}
		return false
	}
	if err.Kind == NoFunction {
		k.lacks[function] = true
		return false
	}
	one.problem = err.Error()
	switch {
	case err.Kind == Busy:
		// Many questions at once are not its fault, and one that takes too
		// long is counted by itself.
		return false
	case err.Kind == NotAllowed: // see changed
		h.minute(k)
		k.lose(now, err.Error())
		return false
	case r.innocent:
		return false
	case r.death != 0 && r.death == one.death:
		// The same end as for another question: all extensions share a
		// process, and the end can be the fault of another one.
		return false
	}
	one.death = r.death
	k.write(Line{Time: now, Text: err.Error(), Problem: true})
	if one.failed++; one.failed < failures {
		return false
	}
	one.until = now.Add(pause)
	tell, one.told = !one.told, true
	return tell
}

func (k *known) write(l Line) {
	if len(k.log) >= logLines {
		k.log = append(k.log[:0], k.log[len(k.log)-logLines+1:]...)
	}
	k.log = append(k.log, l)
}

// What follows reads answers. They can come from a process that a script
// has taken over, so each is checked in full.

var kinds = map[Kind]bool{Code: true, Answer: true, Time: true, Memory: true, Busy: true, Large: true, Stopped: true, NoFunction: true}

func clean(e *Error) *Error {
	out := *e
	if !kinds[out.Kind] {
		out.Kind = Stopped
	}
	out.Message = short(strings.ToValidUTF8(out.Message, "\uFFFD"))
	if out.Line < 0 || out.Column < 0 {
		out.Line, out.Column = 0, 0
	}
	return &out
}

func encode(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func connectionQuestion(c Connection) question {
	if c.Names == nil {
		c.Names = []string{}
	}
	if c.Apps == nil {
		c.Apps = []string{}
	}
	return question{Function: OnConnection, Head: encode(c)}
}

func readVerdict(r reply) (Verdict, *Error) {
	var v Verdict
	if len(r.Head) > headLimit || json.Unmarshal(r.Head, &v) != nil {
		return Verdict{}, crashed()
	}
	switch {
	case v.Block:
		return Verdict{Block: true}, nil
	case v.Yes:
		return Verdict{Yes: true}, nil
	case len(v.Word) > wordLimit || strings.ContainsFunc(v.Word, unicode.IsControl):
		return Verdict{}, &Error{Kind: Answer, Message: "the word it answered with is too long or has signs that no rule can have"}
	}
	return Verdict{Word: v.Word}, nil
}

// Clean is a message as a script gets it.
func Clean(m Message) Message {
	u := func(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }
	m.URL, m.Method = u(m.URL), u(m.Method)
	headers := make(map[string][]string, len(m.Headers))
	for name, values := range m.Headers {
		if len(values) == 0 {
			continue
		}
		var all []string
		for _, v := range values {
			all = append(all, u(v))
		}
		headers[strings.ToLower(u(name))] = all
	}
	m.Headers = headers
	return m
}

// fit makes m what a script gets, without a body that it does not get.
func (l Limits) fit(m Message) Message {
	m = Clean(m)
	if m.Body != nil && (len(*m.Body) > l.Body || !utf8.ValidString(*m.Body)) {
		m.Body = nil
	}
	if m.Body == nil {
		m.Format = protobuf.None
	}
	m.Protobuf = m.Format != protobuf.None
	return m
}

// formatOf is what the headers of a message say of its body.
func formatOf(m Message) protobuf.Format {
	for name, v := range m.Headers {
		if len(v) > 0 && strings.EqualFold(name, "content-type") {
			return protobuf.FormatOf(v[0])
		}
	}
	return protobuf.None
}

// packed is what a text of an extension stands for (protobuf.None: for itself).
func packed(f protobuf.Format, text string) (string, *Error) {
	if f == protobuf.None || text == "" {
		return text, nil
	}
	b, err := f.Bytes(text)
	if err != nil {
		return "", &Error{Kind: Answer, Message: err.Error()}
	}
	return string(b), nil
}

func messageQuestion(function string, m Message) question {
	return question{Function: function, Head: encode(m), Body: m.Body}
}

func readChange(function string, m Message, r reply) (Change, *Error) {
	bad := func(why string) (Change, *Error) { return Change{}, &Error{Kind: Answer, Message: why} }
	var g given
	if len(r.Head) > headLimit || json.Unmarshal(r.Head, &g) != nil {
		return Change{}, crashed()
	}
	if g.Block {
		return Change{Block: true}, nil
	}
	c := Change{Reply: g.Reply, Message: g.Message}
	switch {
	case g.Reply && function != OnRequest, !g.Same && r.Body == nil, !g.Same && !g.Reply && m.Body == nil:
		return Change{}, crashed() // prelude.js and script.go never say this
	case !g.Same:
		c.Message.Body = r.Body
	}
	headers, err := readHeaders(m.Headers, g.Message.Headers, g.Reply)
	if err != nil {
		return Change{}, err
	}
	c.Message.Headers, c.Message.Format = headers, m.Format
	if body := c.Message.Body; body != nil {
		f := protobuf.None
		if c.Message.Protobuf {
			// The type can be another one now.
			if f = formatOf(c.Message); f == protobuf.None && !g.Reply {
				f = m.Format
			}
			f = cmp.Or(f, protobuf.Message)
		}
		c.Message.Format = f
		if c.Data, err = packed(f, *body); err != nil {
			return Change{}, err
		}
	}
	if g.Reply || function == OnAnswer {
		if (g.Reply || c.Message.Status != m.Status) && (c.Message.Status < 200 || c.Message.Status > 599) {
			return bad("status must be a number from 200 to 599")
		}
		// These are of the request, which has long gone.
		c.Message.URL, c.Message.Method = m.URL, m.Method
		return c, nil
	}
	c.Message.Status = 0
	if c.Message.Method != m.Method && (c.Message.Method == "HEAD" || m.Method == "HEAD") {
		return bad("HEAD cannot be changed, nor put in the place of another method")
	}
	// CONNECT asks for a tunnel, which no page and no app does here.
	if c.Message.Method != m.Method && (!token(c.Message.Method) || strings.EqualFold(c.Message.Method, "CONNECT")) {
		return bad("the method is not allowed")
	}
	if c.Message.URL != m.URL {
		before, err := url.Parse(m.URL)
		after, err2 := url.Parse(c.Message.URL)
		if err != nil || err2 != nil || strings.ContainsFunc(c.Message.URL, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
			return bad("the address cannot be read")
		}
		// The site is in the rule and not in the code: an extension never
		// makes Snake open another one.
		if after.Scheme != before.Scheme || after.Host != before.Host || after.User != nil || after.Opaque != "" {
			return bad("an extension can change the path of an address, not its site")
		}
		c.Message.URL = after.String()
	}
	return c, nil
}

// fixed are the headers that say which site a message is for, where it ends
// and how its body is packed, which a script always gets unpacked. They are Snake's: with others a site could read one message as two.
var fixed = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true, "keep-alive": true,
	"proxy-connection": true, "te": true, "trailer": true, "upgrade": true, "expect": true, "content-encoding": true,
}

// readHeaders checks the headers that a script gives back, and gives them
// names in lower case. before are those it got.
func readHeaders(before, after map[string][]string, reply bool) (map[string][]string, *Error) {
	bad := func(why, name string) (map[string][]string, *Error) {
		return nil, &Error{Kind: Answer, Message: why + ": " + short(name)}
	}
	out := make(map[string][]string, len(after))
	for given, values := range after {
		name := strings.ToLower(given)
		if v := before[given]; !reply && len(v) > 0 && slices.Equal(values, v) && out[given] == nil {
			out[given] = v // whatever the site or the app put there
			continue
		}
		if !token(given) {
			return bad("the name of a header is not allowed", given)
		}
		if _, twice := out[name]; twice {
			return bad("a header is there twice, in small and in capital letters", given)
		}
		for _, v := range values {
			if strings.ContainsFunc(v, func(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f }) {
				return bad("a header has a line break or another sign that is not allowed", given)
			}
		}
		if fixed[name] {
			if reply {
				continue // Snake writes its own
			}
			if !slices.Equal(values, before[name]) {
				return bad("an extension cannot change this header", given)
			}
		}
		if len(values) > 0 {
			out[name] = values
		}
	}
	if !reply {
		for name := range fixed {
			if v := before[name]; len(v) > 0 {
				out[name] = v // taken out, or left out of a new object
			}
		}
	}
	return out, nil
}

// token says whether s can be a method or the name of a header (RFC 9110,
// section 5.6.2).
func token(s string) bool {
	return s != "" && len(s) <= 256 && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r))
	})
}
