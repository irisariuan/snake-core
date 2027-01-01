package extension

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"modernc.org/quickjs"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/protobuf"
)

// Tests of an extension: a second script, by the one who writes the extension,
// that asks the first one made-up questions and looks at what it answers.
//
//	test("blocks ads", (x) => {
//	  equal(x.request({ url: "https://example.com/ads" }), "block");
//	});
//
// Each test gets the extension anew, in engines of its own with the real limits,
// doors and checks of answers. Storage, network and other extensions are
// stand-ins: nothing leaves, and nothing is kept.

//go:embed testing.js
var testingCode string

// TestsLimit is the most bytes the tests of an extension have.
const TestsLimit = 256 << 10

const (
	// onTests is the question.Function of a job that runs tests. No script has
	// a say in it: it is none of functions.
	onTests = "tests"

	testsMost = 200
	// testTime is for one test with all that it asks, runTime for all.
	testTime = 2 * time.Second
	runTime  = 10 * time.Second
	// testName is the most bytes of a name, testTexts of all messages, and
	// testLog of all logs together. In JSON each can become six, and all has to
	// fit in a frame: one that is too long ends the process.
	testName  = 100
	testTexts = 16 << 10
	testLeast = testTexts / testsMost // stays for the message of each later test
	testLog   = 32 << 10
	testLogs  = 200 // lines of a test
	// aLine is what a line takes of testLog besides its own bytes, and aCall
	// what a request or a message takes of bench.room besides its texts.
	aLine = 4
	aCall = 200
)

// TestResult is what came of one test.
type TestResult struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	// Message says why it failed, Line and Column where in the tests, from 1; 0
	// if not known.
	Message string `json:"message,omitempty"`
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
	// Log is what the test and the extension wrote meanwhile.
	Log []string `json:"log,omitempty"`
}

// Tested is what came of all tests.
type Tested struct {
	Tests []TestResult `json:"tests"`
	// Log is what the tests wrote before the first one began.
	Log []string `json:"log,omitempty"`
	// Err is why the tests did not run at all: with InCode the extension's
	// code has the error, else the tests have it.
	Err    *Error `json:"error,omitempty"`
	InCode bool   `json:"in_code,omitempty"`
}

// Test runs tests of code that is not in use.
func (h *Host) Test(code, tests string) Tested {
	out := Tested{Tests: []TestResult{}}
	if out.Err = tooLong(code); out.Err != nil {
		out.InCode = true
		return out
	}
	if len(tests) > TestsLimit {
		out.Err = &Error{Kind: Code, Message: "the tests are too long"}
		return out
	}
	if !utf8.ValidString(tests) {
		out.Err = &Error{Kind: Code, Message: "the tests are not text"}
		return out
	}
	r := h.engine.ask(job{Code: code, Once: true, question: question{Function: onTests, Body: &tests}})
	if r.Err != nil {
		out.Err = clean(r.Err)
		return out
	}
	var t Tested
	if r.Body == nil || json.Unmarshal([]byte(*r.Body), &t) != nil || len(t.Tests) > testsMost {
		out.Err = crashed()
		return out
	}
	if t.Tests == nil {
		t.Tests = []TestResult{}
	}
	if t.Err != nil {
		t.Err = clean(t.Err)
	}
	return t
}

// runTests is Test in the place where scripts run.
func runTests(code, tests string, limits Limits) reply {
	run := testRun{code: code, tests: tests, limits: limits, texts: testTexts, log: testLog}
	t := run.all()
	b := string(encode(t))
	if len(b) > 2*limits.Body { // see live.read. testTexts and testLog keep it from that
		return reply{Err: &Error{Kind: Answer, Message: "what the tests wrote is too long"}}
	}
	return reply{Body: &b}
}

type testRun struct {
	code, tests string
	limits      Limits
	texts, log  int // left of testTexts and testLog
	bench       *bench
}

// within is s as far as there is room for it.
func within(s string, left *int) string {
	if len(s) > *left {
		s = strings.ToValidUTF8(s[:*left], "")
	}
	*left -= len(s)
	return s
}

func (r *testRun) lines(all []string) (out []string) {
	for _, l := range all {
		if r.log <= aLine {
			break
		}
		r.log -= aLine
		out = append(out, within(l, &r.log))
	}
	return out
}

func (r *testRun) all() (out Tested) {
	out.Tests = []TestResult{}
	// The code by itself first: an error in it is not one of each test.
	wishes, err := Wishes(r.code)
	if err == nil {
		var s *script
		if s, _, err = load(r.code, r.limits, nothing{}, accessOf("", wishes)); err == nil {
			s.close()
		}
	}
	if err != nil {
		out.Err, out.InCode = err, true
		return out
	}
	began := time.Now()
	r.bench = &bench{}
	s, names, err := r.load()
	out.Log = r.lines(r.bench.lines)
	if err != nil {
		out.Err = err
		return out
	}
	defer func() {
		if s != nil {
			s.close()
		}
	}()
	switch {
	case len(names) == 0:
		out.Err = &Error{Kind: Code, Message: "there is no test: write one as in test(\"name\", (x) => { ... })"}
		return out
	case len(names) > testsMost:
		out.Err = &Error{Kind: Code, Message: fmt.Sprintf("there are more than %d tests", testsMost)}
		return out
	}
	for i, name := range names {
		if len(name) > testName {
			name = strings.ToValidUTF8(name[:testName], "") + "..."
		}
		one := TestResult{Name: name}
		var err *Error
		limit := min(testTime, runTime-time.Since(began))
		if s == nil && limit > 0 {
			// The one before failed.
			var now []string
			if s, now, err = r.load(); err == nil && len(now) != len(names) {
				err = &Error{Kind: Code, Message: "the tests are others each time they are read"}
			}
		}
		switch {
		case limit <= 0:
			err = &Error{Kind: Time, Message: fmt.Sprintf("it did not run: all tests together have %d seconds", runTime/time.Second)}
		case err == nil:
			r.bench = newBench(r.code, r.limits, wishes)
			err = s.test(limit, i)
			r.bench.end()
			one.Log = r.lines(r.bench.lines)
		}
		if one.Passed = err == nil; err != nil {
			room := r.texts - testLeast*(len(names)-i-1)
			r.texts -= room
			one.Message, one.Line, one.Column = within(err.Message, &room), err.Line, err.Column
			r.texts += room
			// Also after an error of its own: what it left in promises would
			// run in the next one.
			if s != nil {
				s.close()
				s = nil
			}
		}
		out.Tests = append(out.Tests, one)
	}
	return out
}

// load runs the tests' code once, which only tells which tests there are.
func (r *testRun) load() (s *script, names []string, err *Error) {
	s, e := newScript(r.limits)
	if e != nil {
		return nil, nil, e
	}
	err = s.guard(func() *Error {
		// The bench is another one for each test.
		if e := s.wrap(testingCode, func(args []any) (any, error) { return r.bench.call(args) }); e != nil {
			return &Error{Kind: Stopped, Message: e.Error()}
		}
		start := time.Now()
		s.vm.SetEvalTimeout(r.limits.Start)
		v, e := s.vm.EvalValue(r.tests, quickjs.EvalGlobal)
		if e == nil {
			v.Free()
		}
		if err := s.failed(e, start, r.limits.Start); err != nil {
			return err
		}
		text, err := s.call(r.limits.Start, start, "names")
		if err != nil {
			return err
		}
		if json.Unmarshal([]byte(text), &names) != nil {
			return crashed()
		}
		return nil
	})
	if err != nil {
		s.close()
		return nil, nil, err
	}
	return s, names, nil
}

func (s *script) test(limit time.Duration, i int) *Error {
	return s.guard(func() *Error {
		start := time.Now()
		_, err := s.call(limit, start, "test", i)
		if err == nil {
			err = s.promises(limit, start)
		}
		if err != nil {
			err.Message = strings.TrimPrefix(err.Message, "Error: ") // one that testing.js made
		}
		return err
	})
}

// promises runs what a test left to promises, to say that it does not count.
func (s *script) promises(limit time.Duration, start time.Time) *Error {
	s.vm.SetEvalTimeout(max(limit-time.Since(start), time.Nanosecond))
	n, err := s.vm.ExecutePendingJobs()
	if e := s.failed(err, start, limit); e != nil {
		return e
	}
	if n > 0 {
		return &Error{Kind: Code, Message: "promises cannot be used: nothing in a test waits for them"}
	}
	return nil
}

// bench is what stands around the extension in one test.
type bench struct {
	code   string
	limits Limits
	wishes []Wish
	closed map[string]bool // by Wish.Door
	stores *Stores
	run    [2]*script // as in loaded
	calls  []call
	sent   []send
	starts []Start
	heavy  int      // of room, by these two
	logged []string // by the extension
	lines  []string // by both
}

func newBench(code string, limits Limits, wishes []Wish) *bench {
	return &bench{code: code, limits: limits, wishes: wishes, closed: map[string]bool{}, stores: newStores(limits)}
}

// room is for what the extension wants to send, in bytes. A test gets all of it
// at once, as a copy.
func (b *bench) room() int { return b.limits.Store + TextLimit }

// end leaves the lines.
func (b *bench) end() {
	for i, s := range b.run {
		if s != nil {
			s.close()
			b.run[i] = nil
		}
	}
}

func (b *bench) open() (open []Wish) {
	for _, w := range b.wishes {
		if !b.closed[w.Door] {
			open = append(open, w)
		}
	}
	return open
}

func (b *bench) write(lines []string, extension bool) {
	for _, l := range lines {
		if len(b.lines) < testLogs {
			b.lines = append(b.lines, l)
		}
		if extension && len(b.logged) < testLogs {
			b.logged = append(b.logged, l)
		}
	}
}

// inCode is an error of the extension, as a test gets it.
func inCode(err *Error) error {
	if err.Line > 0 {
		return fmt.Errorf("the extension, line %d: %s", err.Line, err.Message)
	}
	return errors.New("the extension: " + err.Message)
}

// ask asks the extension as runner.run does, and does what it wants.
func (b *bench) ask(q question) (reply, error) {
	if err := tooLarge(q); err != nil {
		return reply{}, inCode(err)
	}
	s := &b.run[kindOf(q.Function)]
	if *s == nil {
		one, log, err := load(b.code, b.limits, b.backing(), accessOf("", b.open()))
		b.write(log, true)
		if err != nil {
			return reply{}, inCode(err)
		}
		*s = one
	}
	r := (*s).ask(q)
	b.write(r.Log, true)
	if r.Err != nil {
		if k := r.Err.Kind; k != Code && k != Answer && k != NoFunction {
			(*s).close()
			*s = nil
		}
		return r, inCode(r.Err)
	}
	if _, full := b.stores.apply(r.did.Writes); full != nil {
		b.write([]string{notSaved}, true)
	}
	for _, c := range r.did.Calls {
		b.heavy += aCall + len(c.URL) + len(c.Note)
		for name, values := range c.Headers {
			for _, v := range values {
				b.heavy += aLine + len(name) + len(v)
			}
		}
		if c.Body != nil {
			b.heavy += len(*c.Body)
		}
	}
	for _, m := range r.did.Sends {
		b.heavy += aCall + len(m.Text)
	}
	for _, s := range r.Starts {
		b.heavy += aLine + len(s.Trigger) + len(s.Text)
	}
	if b.heavy > b.room() {
		return r, errors.New("the extension sends too much for one test")
	}
	b.calls, b.sent = append(b.calls, r.did.Calls...), append(b.sent, r.did.Sends...)
	b.starts = append(b.starts, r.Starts...)
	return r, nil
}

// backing: what the extension writes is done by ask.
func (b *bench) backing() backing { return benchStores{b.stores} }

type benchStores struct{ *Stores }

func (benchStores) commit(uint64, deeds) {}

// strict reads what a test gives. A name that does not exist is a mistake
// that would otherwise make a test pass.
func strict(text string, to any) error {
	d := json.NewDecoder(bytes.NewReader([]byte(text)))
	d.DisallowUnknownFields()
	err := d.Decode(to)
	if err == nil {
		return nil
	}
	if _, name, ok := strings.Cut(err.Error(), "unknown field "); ok {
		return errors.New("there is nothing called " + short(name) + " here")
	}
	var kind *json.UnmarshalTypeError
	if errors.As(err, &kind) && kind.Field != "" {
		return fmt.Errorf("%s cannot be a %s", kind.Field, kind.Value)
	}
	return errors.New("this cannot be read: " + short(err.Error()))
}

// call is what testing.js reaches. Texts come and go as JSON.
func (b *bench) call(args []any) (any, error) {
	text := func(i int) string {
		if i < len(args) {
			if s, ok := args[i].(string); ok {
				return strings.ToValidUTF8(s, "\uFFFD")
			}
		}
		return ""
	}
	give := func(v any, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		var out strings.Builder
		e := json.NewEncoder(&out)
		e.SetEscapeHTML(false) // six bytes for one
		err = e.Encode(v)
		return out.String(), err
	}
	if text(0) == "log" {
		l := text(1)
		if len(l) > logWidth {
			l = strings.ToValidUTF8(l[:logWidth], "") + "..."
		}
		b.write([]string{l}, false)
		return nil, nil
	}
	if b.stores == nil {
		return nil, errors.New("this can only be used inside a test")
	}
	switch what := text(0); what {
	case OnConnection:
		return give(b.connection(text(1)))
	case "call":
		return give(b.declared(text(1), text(2), text(3)))
	case OnRequest, OnAnswer:
		return give(b.message(what, text(1)))
	case OnWebSocket:
		return give(b.socket(text(1)))
	case OnMessage:
		return nil, b.sends(text(1))
	case OnArrived:
		return nil, b.arrives(text(1))
	case OnDownloaded:
		return nil, b.downloads(text(1))
	case OnTimer:
		return nil, b.rings(text(1))
	case "close":
		return nil, b.shut(text(1))
	case "requests":
		type request struct {
			call
			Body *string `json:"body"`
		}
		all := []request{}
		for _, c := range b.calls {
			if c.Headers == nil {
				c.Headers = map[string][]string{}
			}
			all = append(all, request{c, c.Body})
		}
		return give(all, nil)
	case "sent":
		type message struct {
			To   string `json:"to"`
			Text string `json:"text"`
		}
		all := []message{}
		for _, s := range b.sent {
			all = append(all, message(s))
		}
		return give(all, nil)
	case "started":
		type start struct {
			Trigger string `json:"trigger"`
			Text    string `json:"text"`
		}
		all := []start{}
		for _, s := range b.starts {
			all = append(all, start(s))
		}
		return give(all, nil)
	case "logged":
		return give(append([]string{}, b.logged...), nil)
	case "get", "set", "names":
		area, err := b.area(text(1))
		if err != nil {
			return nil, err
		}
		switch what {
		case "get":
			if v, ok := b.stores.get(area, text(2)); ok {
				return give(v, nil)
			}
			return nil, nil
		case "names":
			return give(append([]string{}, b.stores.names(area)...), nil)
		}
		w := Write{Area: area, Name: text(2)}
		if w.Name == "" || len(w.Name) > valueName {
			return nil, fmt.Errorf("the name of a value has 1 to %d letters", valueName)
		}
		if len(args) > 3 && args[3] != nil {
			v := text(3)
			w.Value = &v
		}
		_, _, w.gen = b.stores.about(area)
		if _, full := b.stores.apply([]Write{w}); full != nil {
			return nil, errors.New("the storage is full")
		}
		return nil, nil
	}
	return nil, errors.New("there is no such function")
}

func testConnection(text string) (Connection, error) {
	c := Connection{Port: 443, Protocol: "tcp", Hour: 12, Weekday: 1}
	err := strict(text, &c)
	if c.Apps == nil && c.App != "" {
		c.Apps = []string{c.App}
	}
	return c, err
}

// declared calls a function that the code declares for rules. What goes to it is
// written as the script gets it.
func (b *bench) declared(name, of, args string) (any, error) {
	all, _ := Declares(b.code)
	d := declared(all, name, false)
	if d == nil {
		return nil, fmt.Errorf("the code does not declare this at its top: // @function %s(...)", short(name))
	}
	c, err := testConnection(of)
	if err != nil {
		return nil, err
	}
	var raw [][]any // nil for what is left out
	if err := json.Unmarshal([]byte(args), &raw); err != nil {
		return nil, err
	}
	if len(raw) > len(d.Params) {
		return nil, fmt.Errorf("%s takes %d values, not %d", d.Name, len(d.Params), len(raw))
	}
	given := make([]Given, len(d.Params))
	for i, p := range d.Params {
		switch {
		case i < len(raw) && len(raw[i]) == 1:
			g, ok := testGiven(p, raw[i][0])
			if !ok {
				return nil, fmt.Errorf("%s: %s cannot be this. Write it as the function gets it: a time as \"22:30\", a duration in milliseconds, a speed in bytes a second", d.Name, p.Name)
			}
			given[i] = g
		case !p.Left:
			return nil, fmt.Errorf("%s: %s is missing", d.Name, p.Name)
		case p.Default != nil:
			given[i] = Given{*p.Default}
		}
	}
	q, bad := callQuestion(d, c, given)
	if bad != nil {
		return nil, bad
	}
	r, err := b.ask(q)
	if err != nil {
		return nil, err
	}
	v, bad := readCalled(d, r)
	switch {
	case bad != nil:
		return nil, inCode(bad)
	case d.Result == hiss.Bool:
		return v.Num != 0, nil
	case d.Result == hiss.Number:
		return v.Num, nil
	}
	return v.Text, nil
}

// testGiven is forScript the other way round.
func testGiven(p hiss.DeclaredParam, raw any) (out Given, ok bool) {
	if raw == nil {
		return nil, p.Default == nil && (p.Left || p.Type.None)
	}
	all, list := raw.([]any)
	if !list {
		all = []any{raw}
	} else if !p.Type.Many || len(all) == 0 {
		return nil, false
	}
	for _, x := range all {
		v := hiss.Value{Kind: p.Kind}
		switch x := x.(type) {
		case string:
			v.Text = x
			if ok = p.Kind == hiss.Text || p.Kind == hiss.Site; p.Kind == hiss.Time {
				at, err := time.Parse("15:04", x)
				v.Text, v.Num, ok = "", float64(at.Hour()*60+at.Minute()), err == nil
			}
		case bool:
			if ok = p.Kind == hiss.Bool; x {
				v.Num = 1
			}
		case float64:
			v.Num, ok = x, p.Kind == hiss.Number || p.Kind == hiss.Speed
			if p.Kind == hiss.Long {
				v.Num, ok = x/1000, true
			}
		default:
			ok = false
		}
		if !ok {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

func (b *bench) connection(text string) (any, error) {
	c, err := testConnection(text)
	if err != nil {
		return nil, err
	}
	r, err := b.ask(connectionQuestion(c))
	if err != nil {
		return nil, err
	}
	v, bad := readVerdict(r)
	switch {
	case bad != nil:
		return nil, inCode(bad)
	case v.Block:
		return "block", nil
	case v.Word != "":
		return v.Word, nil
	}
	return v.Yes, nil
}

// testMessage is a request or an answer as a test has it.
type testMessage struct {
	Message
	Body *string `json:"body"`
	// Protobuf is there in place of Body if that stands for it.
	Protobuf *string `json:"protobuf,omitempty"`
	// Replied: the extension answered the request itself.
	Replied bool `json:"replied,omitempty"`
}

func (b *bench) message(function, text string) (any, error) {
	empty := ""
	m := testMessage{Message: Message{Method: "GET"}, Body: &empty} // null: the script does not get it
	if function == OnAnswer {
		m.Status = 200
	}
	if err := strict(text, &m); err != nil {
		return nil, err
	}
	if m.URL == "" {
		return nil, errors.New("give it a url")
	}
	m.Message.Body = m.Body
	if m.Protobuf != nil {
		m.Message.Body, m.Format = m.Protobuf, cmp.Or(formatOf(m.Message), protobuf.Message)
	}
	in := b.limits.fit(m.Message)
	r, err := b.ask(messageQuestion(function, in))
	if err != nil {
		return nil, err
	}
	c, bad := readChange(function, in, r)
	switch {
	case bad != nil:
		return nil, inCode(bad)
	case c.Block:
		return "block", nil
	}
	out := testMessage{Message: c.Message, Body: c.Message.Body, Replied: c.Reply}
	if out.Body == nil && !c.Reply {
		out.Body = in.Body
	}
	if out.Format != protobuf.None {
		out.Body, out.Protobuf = nil, out.Body
	}
	return out, nil
}

func (b *bench) socket(text string) (any, error) {
	type message struct {
		SocketMessage
		Text     *string `json:"text"`
		Protobuf *string `json:"protobuf,omitempty"`
	}
	m := message{Text: new(string)} // null: the script does not get it
	if err := strict(text, &m); err != nil {
		return nil, err
	}
	if m.URL == "" {
		return nil, errors.New("give it a url")
	}
	m.SocketMessage.Text, m.SocketMessage.Protobuf = m.Text, m.Protobuf
	if m.Protobuf != nil {
		m.SocketMessage.Text = nil
	}
	in := b.limits.fitSocket(m.SocketMessage)
	r, err := b.ask(socketQuestion(in))
	if err != nil {
		return nil, err
	}
	c, bad := readSocket(in, r)
	switch {
	case bad != nil:
		return nil, inCode(bad)
	case c.Block:
		return "block", nil
	case c.Text != nil:
		if in.Text = c.Text; c.Protobuf {
			in.Text, in.Protobuf = nil, c.Text
		}
	}
	return message{in, in.Text, in.Protobuf}, nil
}

// asksFor is the error of a door that the code does not have or a test closed.
func (b *bench) asksFor(line string, is func(Wish) bool) error {
	if !slices.ContainsFunc(b.wishes, is) {
		return errors.New("the code does not ask for this at its top: // @" + line)
	}
	if !slices.ContainsFunc(b.open(), is) {
		return errors.New("the test closed this door: @" + line)
	}
	return nil
}

func (b *bench) sends(text string) error {
	var m struct{ From, Text string }
	if err := strict(text, &m); err != nil {
		return err
	}
	from := match.ExtensionKey(m.From)
	if err := b.asksFor("message from "+short(m.From), func(w Wish) bool { return w.Kind == WishFrom && match.ExtensionKey(w.Name) == from }); err != nil {
		return err
	}
	if len(m.Text) > TextLimit {
		return fmt.Errorf("a message to an extension has %d KB at most", TextLimit>>10)
	}
	_, err := b.ask(sentQuestion(m.From, m.Text))
	return err
}

func (b *bench) arrives(text string) error {
	var a struct {
		URL, Note, Error string
		Status           int
		Headers          map[string][]string
		Body             *string
	}
	if err := strict(text, &a); err != nil {
		return err
	}
	if err := b.asksFor("network", func(w Wish) bool { return w.Kind == WishNetwork }); err != nil {
		return err
	}
	if a.URL == "" { // of the last request with this note
		for _, c := range b.calls {
			if c.Note == a.Note {
				a.URL = c.URL
			}
		}
		if a.URL == "" {
			return errors.New("the extension made no request with this note: give the answer a url")
		}
	}
	if a.Error != "" {
		a.Status, a.Body = 0, nil
	} else {
		if a.Status == 0 {
			a.Status = 200
		}
		if a.Body == nil {
			a.Body = new(string)
		}
		if err := b.fits(*a.Body); err != nil {
			return err
		}
	}
	_, err := b.ask(arrivedQuestion(a.Note, Arrival{a.URL, a.Status, Clean(Message{Headers: a.Headers}).Headers, a.Body}, a.Error))
	return err
}

func (b *bench) downloads(text string) error {
	var d struct{ Name, URL, Body string }
	if err := strict(text, &d); err != nil {
		return err
	}
	is := func(w Wish) bool {
		return w.Kind == WishDownload && match.ExtensionKey(w.Name) == match.ExtensionKey(d.Name)
	}
	if err := b.asksFor("download "+short(d.Name), is); err != nil {
		return err
	}
	if err := b.fits(d.Body); err != nil {
		return err
	}
	w := b.wishes[slices.IndexFunc(b.wishes, is)]
	_, err := b.ask(downloadedQuestion(w, &d.Body))
	return err
}

func (b *bench) rings(text string) error {
	t := struct {
		Name                  string
		Hour, Minute, Weekday int
	}{Hour: 12, Weekday: 1}
	if err := strict(text, &t); err != nil {
		return err
	}
	if err := b.asksFor("timer "+short(t.Name), func(w Wish) bool {
		return w.Kind == WishTimer && match.ExtensionKey(w.Name) == match.ExtensionKey(t.Name)
	}); err != nil {
		return err
	}
	_, err := b.ask(timerQuestion(t.Name, t.Hour, t.Minute, t.Weekday))
	return err
}

func (b *bench) fits(body string) error {
	if len(body) > b.limits.Body {
		return fmt.Errorf("an extension gets a body of %d KB at most", b.limits.Body>>10)
	}
	return nil
}

func (b *bench) area(name string) (string, error) {
	kind, line := WishStorage, "storage"
	if name != "" {
		kind, line = WishShared, "shared "+short(name)
	}
	for _, w := range b.wishes {
		if w.Kind == kind && match.ExtensionKey(w.Name) == match.ExtensionKey(name) {
			return w.Area(""), nil
		}
	}
	return "", errors.New("the code does not ask for this at its top: // @" + line)
}

// shut closes doors: one, as in "shared ads", or all of a kind. As on a
// device, the code then runs anew.
func (b *bench) shut(door string) error {
	door = match.ExtensionKey(strings.Join(strings.Fields(door), " "))
	found := false
	for _, w := range b.wishes {
		names := []string{w.Door, w.Kind, w.Kind + " " + w.Name}
		if w.Kind == WishTo || w.Kind == WishFrom {
			names = append(names, "message", "message "+w.Kind+" "+w.Name)
		}
		if w.Kind != WishExcept && slices.ContainsFunc(names, func(n string) bool { return match.ExtensionKey(n) == door }) {
			b.closed[w.Door], found = true, true
		}
	}
	if !found {
		return errors.New("the code does not ask for this at its top: // @" + short(door))
	}
	b.end()
	return nil
}
