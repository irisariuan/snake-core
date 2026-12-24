package extension

import (
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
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
}

// Line is a line of an extension's log.
type Line struct {
	Time    time.Time `json:"time"`
	Text    string    `json:"text"`
	Problem bool      `json:"problem,omitempty"` // why it gave no answer
}

// State is how an extension does.
type State struct {
	// Paused is until when it is not asked, zero if it is.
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

	mu   sync.Mutex
	have map[string]*known
}

type known struct {
	Source
	log []Line
	// [0] is for messages, [1] for connections, as they run apart.
	of [2]health
}

type health struct {
	failed  int
	told    bool
	until   time.Time
	problem string
}

// NewHost makes a Host. paused can be nil; it must not call the Host.
func NewHost(engine Engine, limits Limits, paused func(name string, problem error)) *Host {
	return &Host{engine: engine, limits: limits, paused: paused, now: time.Now, have: map[string]*known{}}
}

// Set takes the extensions of the settings. One whose code is as before
// goes on with its log and its notes.
func (h *Host) Set(all []Source) {
	h.mu.Lock()
	defer h.mu.Unlock()
	next := map[string]*known{}
	for _, s := range all {
		old := h.have[s.Name]
		if old == nil || old.Code != s.Code {
			next[s.Name] = &known{Source: s}
			continue
		}
		if old.Allowed && !s.Allowed {
			h.engine.forget(s.Name)
		}
		old.Source = s
		next[s.Name] = old
	}
	for name, old := range h.have {
		if n := next[name]; n != old {
			h.engine.forget(name)
		}
	}
	h.have = next
}

// Close ends the engine.
func (h *Host) Close() { h.engine.Close() }

// Log is what an extension wrote, and why answers of it are missing.
func (h *Host) Log(name string) []Line {
	h.mu.Lock()
	defer h.mu.Unlock()
	if k := h.have[name]; k != nil {
		return append([]Line{}, k.log...)
	}
	return []Line{}
}

// ClearLog empties the log.
func (h *Host) ClearLog(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if k := h.have[name]; k != nil {
		k.log = nil
	}
}

// State says how an extension does.
func (h *Host) State(name string) State {
	h.mu.Lock()
	defer h.mu.Unlock()
	var s State
	k := h.have[name]
	if k == nil {
		return s
	}
	for _, one := range k.of {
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
	var v Verdict
	err := h.ask(name, connectionQuestion(c), func(r reply) (e *Error) {
		v, e = readVerdict(r)
		return e
	})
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

func (h *Host) message(name, function string, m Message) (Change, error) {
	m = h.fit(m)
	var c Change
	err := h.ask(name, messageQuestion(function, m), func(r reply) (e *Error) {
		c, e = readChange(function, m, r)
		return e
	})
	return c, err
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
	r := h.engine.ask(job{Code: code, Once: true})
	t := Trial{Info: Info{Functions: []string{}}, Log: lines(r.Log)}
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
		if f == OnConnection || f == OnRequest || f == OnAnswer {
			t.Info.Functions = append(t.Info.Functions, f)
		}
	}
	return t
}

// TryConnection asks code that is not in use about a connection.
func (h *Host) TryConnection(code string, c Connection) Trial {
	r := h.engine.ask(job{Code: code, Once: true, question: connectionQuestion(c)})
	t := Trial{Log: lines(r.Log)}
	if r.Err != nil {
		t.Err = clean(r.Err)
	} else {
		t.Connection, t.Err = readVerdict(r)
	}
	return t
}

// TryMessage asks function request or answer of code that is not in use.
func (h *Host) TryMessage(code, function string, m Message) Trial {
	m = h.fit(m)
	r := h.engine.ask(job{Code: code, Once: true, question: messageQuestion(function, m)})
	t := Trial{Log: lines(r.Log)}
	if r.Err != nil {
		t.Err = clean(r.Err)
	} else {
		t.Message, t.Err = readChange(function, m, r)
	}
	return t
}

// ask asks an extension of the settings and keeps count of its failures.
func (h *Host) ask(name string, q question, read func(reply) *Error) error {
	i := 0
	if q.Function == OnConnection {
		i = 1
	}
	h.mu.Lock()
	k := h.have[name]
	switch {
	case k == nil:
		h.mu.Unlock()
		return &Error{Kind: Missing, Message: "there is no extension " + short(name)}
	case !k.Allowed:
		h.mu.Unlock()
		return &Error{Kind: NotAllowed, Message: "it is not allowed on this device yet"}
	case k.of[i].until.After(h.now()):
		h.mu.Unlock()
		return &Error{Kind: Paused, Message: "it is paused, as it failed several times"}
	}
	code := k.Code
	h.mu.Unlock()

	r := h.engine.ask(job{Name: name, Code: code, question: q})
	err := r.Err
	if err != nil {
		err = clean(err)
	} else {
		err = read(r)
	}

	h.mu.Lock()
	now := h.now()
	for _, l := range lines(r.Log) {
		k.write(Line{Time: now, Text: l})
	}
	one := &k.of[i]
	tell := false
	switch {
	case err == nil:
		*one = health{}
	case err.Kind == Busy:
		// Many questions at once are not its fault, and a script that
		// hangs is counted by the question it hangs on.
		one.problem = err.Error()
	default:
		one.problem = err.Error()
		k.write(Line{Time: now, Text: err.Error(), Problem: true})
		if one.failed++; one.failed >= failures {
			one.until = now.Add(pause)
			tell, one.told = !one.told, true
		}
	}
	h.mu.Unlock()
	if tell && h.paused != nil {
		h.paused(name, err)
	}
	if err != nil {
		return err
	}
	return nil
}

func (k *known) write(l Line) {
	if len(k.log) >= logLines {
		k.log = append(k.log[:0], k.log[len(k.log)-logLines+1:]...)
	}
	k.log = append(k.log, l)
}

// What follows reads answers. They can come from a process that a script
// has taken over, so each is checked in full.

var kinds = map[Kind]bool{Code: true, Answer: true, Time: true, Memory: true, Busy: true, Stopped: true}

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

func lines(log []string) []string {
	out := make([]string, 0, min(len(log), logLines))
	for _, l := range log[:min(len(log), logLines)] {
		if len(l) > logWidth {
			l = l[:logWidth]
		}
		out = append(out, strings.ToValidUTF8(l, "\uFFFD"))
	}
	return out
}

func encode(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func connectionQuestion(c Connection) question {
	if c.Names == nil {
		c.Names = []string{}
	}
	return question{Function: OnConnection, Head: encode(c)}
}

func readVerdict(r reply) (Verdict, *Error) {
	var v Verdict
	if json.Unmarshal(r.Head, &v) != nil {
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
		headers[u(name)] = all
	}
	m.Headers = headers
	return m
}

// fit makes m what a script gets, without a body that it does not get.
func (h *Host) fit(m Message) Message {
	m = Clean(m)
	if m.Body != nil && (len(*m.Body) > h.limits.Body || !utf8.ValidString(*m.Body)) {
		m.Body = nil
	}
	return m
}

func messageQuestion(function string, m Message) question {
	return question{Function: function, Head: encode(m), Body: m.Body}
}

func readChange(function string, m Message, r reply) (Change, *Error) {
	bad := func(why string) (Change, *Error) { return Change{}, &Error{Kind: Answer, Message: why} }
	var g given
	if json.Unmarshal(r.Head, &g) != nil {
		return Change{}, crashed()
	}
	if g.Block {
		return Change{Block: true}, nil
	}
	c := Change{Reply: g.Reply, Message: g.Message}
	if !g.Same {
		c.Message.Body = r.Body
	}
	for name, values := range c.Message.Headers {
		if !token(name) {
			return bad("the name of a header is not allowed: " + short(name))
		}
		for _, v := range values {
			if strings.ContainsFunc(v, func(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f }) {
				return bad("a header has a line break or another sign that is not allowed: " + short(name))
			}
		}
	}
	if g.Reply || function == OnAnswer {
		if function == OnAnswer && g.Reply {
			return Change{}, crashed()
		}
		if c.Message.Status < 200 || c.Message.Status > 599 {
			return bad("status must be a number from 200 to 599")
		}
		// These are of the request, which has long gone.
		c.Message.URL, c.Message.Method = m.URL, m.Method
		if c.Reply && c.Message.Body == nil {
			c.Message.Body = new(string)
		}
		return c, nil
	}
	c.Message.Status = 0
	if c.Message.Method != m.Method && !token(c.Message.Method) {
		return bad("the method is not allowed")
	}
	if c.Message.URL != m.URL {
		before, err := url.Parse(m.URL)
		after, err2 := url.Parse(c.Message.URL)
		if err != nil || err2 != nil {
			return bad("the address cannot be read")
		}
		// The site is in the rule and not in the code: an extension never
		// makes Snake open another one.
		if after.Scheme != before.Scheme || after.Host != before.Host || after.User != nil || after.Opaque != "" {
			return bad("an extension can change the path of an address, not its site")
		}
	}
	return c, nil
}

// token says whether s can be a method or the name of a header (RFC 9110,
// section 5.6.2).
func token(s string) bool {
	return s != "" && len(s) <= 256 && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r))
	})
}
