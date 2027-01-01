package extension

import (
	_ "embed"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"modernc.org/quickjs"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

//go:embed prelude.js
var prelude string

// headLimit is the most bytes of what a script gives back about a message
// besides its body: address, method and headers.
const headLimit = 256 << 10

// script is one extension that is loaded: its code has run, and its
// functions can be called. Not safe for use by several goroutines at once.
type script struct {
	limits Limits
	vm     *quickjs.VM
	run    quickjs.Value // what prelude.js gives back, once wrapped
	// wrapped: there is a run to free.
	wrapped bool
	has     map[string]bool
	desk    *desk
	wishes  []Wish
	// declares are the names it adds to the rules.
	declares []*hiss.Declared
}

// question is one call of a function.
type question struct {
	Function string
	Head     []byte // a Connection or a Message, as JSON
	Dry      bool   // nothing comes of what the script wants to have done
	Body     *string
	// declared is which function OnCall is for. Head says it too: this is only
	// for the Host.
	declared string
}

// reply is what came of it. Log is set with an error too.
type reply struct {
	Head []byte // a Verdict, or a given
	Body *string
	Log  []string
	// did is what else it wants to have done. Only between the script and its
	// runner: see backing.
	did deeds
	// Starts are the triggers it started.
	Starts []Start
	Err    *Error
	// death, with a Stopped, is which end of an engine it was. All questions
	// that waited then have the same; 0 if the engine did not start.
	death uint64
	// innocent, with a Stopped: no script ran at all.
	innocent bool
}

// given is what prelude.js says about a message.
type given struct {
	Block   bool    `json:"block,omitempty"`
	Reply   bool    `json:"reply,omitempty"`
	Same    bool    `json:"same,omitempty"` // the body is as it was
	Wrong   string  `json:"wrong,omitempty"`
	Message Message `json:"message"`
	// Protobuf: what is now the body of a message of a WebSocket is that.
	Protobuf bool `json:"protobuf,omitempty"`
}

func tooLong(code string) *Error {
	if len(code) > CodeLimit {
		return &Error{Kind: Code, Message: "the code is too long"}
	}
	return nil
}

// load runs the code once. The log tells what it wrote meanwhile, also if
// it failed.
// Only what is open in a is there for it.
func load(code string, limits Limits, on backing, a access) (s *script, log []string, err *Error) {
	if err := tooLong(code); err != nil {
		return nil, nil, err
	}
	if !utf8.ValidString(code) {
		return nil, nil, &Error{Kind: Code, Message: "the code is not text"}
	}
	wishes, err := Wishes(code)
	if err != nil {
		return nil, nil, err
	}
	declares, err := Declares(code)
	if err != nil {
		return nil, nil, err
	}
	if s, err = newScript(limits); err != nil {
		return nil, nil, err
	}
	s.declares = declares
	s.wishes, s.desk = wishes, &desk{on: on, limits: limits, access: a}
	err = s.guard(func() *Error {
		if e := s.around(); e != nil {
			return &Error{Kind: Stopped, Message: e.Error()}
		}
		s.vm.SetEvalTimeout(limits.Start)
		start := time.Now()
		v, e := s.vm.EvalValue(code, quickjs.EvalGlobal)
		if e == nil {
			v.Free()
		}
		err := s.failed(e, start, limits.Start)
		if err == nil {
			err = s.look(start)
		}
		var bad *Error
		if log, bad = s.log(limits.Start, start); err == nil {
			err = bad
		}
		return err
	})
	if err != nil {
		s.close()
		return nil, log, err
	}
	return s, log, nil
}

// newScript makes an engine with these limits and nothing in it.
func newScript(limits Limits) (s *script, err *Error) {
	s = &script{limits: limits, has: map[string]bool{}}
	err = s.guard(func() *Error {
		vm, e := quickjs.NewVM()
		if e != nil {
			return &Error{Kind: Stopped, Message: e.Error()}
		}
		s.vm = vm
		vm.SetMemoryLimit(uintptr(limits.Memory))
		vm.SetMaxStackSize(uintptr(limits.Depth))
		vm.SetCanBlock(false)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// guard has a fault in the engine, which is C code in Go's clothes, end this
// script and not the program.
func (s *script) guard(f func() *Error) (err *Error) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if p := recover(); p != nil {
			// What the engine holds may be damaged: it is left as it is.
			s.vm = nil
			err = crashed()
		}
	}()
	return f()
}

// around puts prelude.js around the code that is to come.
func (s *script) around() error {
	if err := s.wrap(prelude, s.desk.call); err != nil {
		return err
	}
	var d struct {
		Own    bool     `json:"own"`
		Shared []string `json:"shared"`
		Sends  bool     `json:"sends"`
		Net    bool     `json:"net"`
		Starts []string `json:"starts"`
	}
	d.Shared, d.Starts = []string{}, []string{}
	for _, w := range s.wishes {
		switch w.Kind {
		case WishStorage:
			d.Own = true
		case WishShared:
			d.Shared = append(d.Shared, match.ExtensionKey(w.Name))
		case WishTrigger:
			d.Starts = append(d.Starts, w.Name)
		case WishTo:
			d.Sends = true
		case WishNetwork:
			d.Net = true
		}
	}
	_, err := s.run.Call(quickjs.UndefinedValue, "doors", string(encode(d)))
	return err
}

// wrap evaluates code like prelude.js, which gets host and gives back s.run.
func (s *script) wrap(code string, host quickjs.HostFunc) error {
	// The name is gone before any other code runs.
	const name = "snake_call"
	if err := s.vm.RegisterHostFunc(name, host); err != nil {
		return err
	}
	maker, err := s.vm.EvalValue(code, quickjs.EvalGlobal)
	if err != nil {
		return err
	}
	defer maker.Free()
	call, err := s.vm.EvalValue("(() => { const c = "+name+"; delete globalThis."+name+"; return c; })()", quickjs.EvalGlobal)
	if err != nil {
		return err
	}
	defer call.Free()
	if s.run, err = maker.CallValue(quickjs.UndefinedValue, call); err != nil {
		return err
	}
	s.wrapped = true
	return nil
}

// look finds the functions of the code.
func (s *script) look(start time.Time) *Error {
	names := slices.Clone(functions)
	for _, d := range s.declares {
		if !d.Trigger {
			names = append(names, d.Name)
		}
	}
	out, err := s.call(s.limits.Start, start, "look", string(encode(names)))
	if err != nil {
		return err
	}
	var info Info
	if json.Unmarshal([]byte(out), &info) != nil {
		return crashed()
	}
	for _, f := range info.Functions {
		s.has[f] = true
	}
	for _, d := range s.declares {
		if !d.Trigger && !s.has[d.Name] {
			return &Error{Kind: Code, Message: "the code has no function " + d.Name + ", though it declares one at its top"}
		}
		s.has[OnCall] = s.has[OnCall] || !d.Trigger
	}
	return nil
}

func (s *script) info() Info {
	info := Info{Functions: []string{}}
	for _, f := range functions {
		if s.has[f] {
			info.Functions = append(info.Functions, f)
		}
	}
	return info
}

func (s *script) close() {
	if s.vm != nil {
		if s.wrapped {
			s.run.Free() // or it would hold everything the script has
		}
		s.vm.Close()
		s.vm = nil
	}
}

// ask calls a function. After a Time, Memory or Stopped the script is not to
// be used again: what it keeps can be half changed, or fill its memory.
func (s *script) ask(q question) (r reply) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if p := recover(); p != nil {
			// What the engine holds may be damaged: it is left as it is.
			s.vm = nil
			r = reply{Err: crashed()}
		}
	}()
	if !s.has[q.Function] {
		r.Err = &Error{Kind: Code, Message: "the code has no function " + q.Function}
		if event(q.Function) || q.Function == OnWebSocket || q.Function == OnCall {
			r.Err = noFunction(q.Function)
		} else if q.Function != OnConnection {
			r.Err = &Error{Kind: Code, Message: "the code has neither a function request nor a function answer"}
			if s.has[OnRequest] || s.has[OnAnswer] || s.has[OnWebSocket] {
				r.Err = noFunction(q.Function)
			}
		}
		return r
	}
	limit := s.limits.time(q.Function)
	start := time.Now()
	var out string
	var err *Error
	s.desk.begin(q.Function)
	defer s.desk.end() // nothing of a call that failed counts
	if q.Function == OnConnection {
		out, err = s.call(limit, start, "connection", string(q.Head))
	} else if q.Function == OnCall {
		out, err = s.call(limit, start, "declared", string(q.Head))
	} else {
		var body any
		if q.Body != nil {
			body = *q.Body
		}
		what := "message"
		if event(q.Function) {
			what = "event"
		} else if q.Function == OnWebSocket {
			what = "websocket"
		}
		out, err = s.call(limit, start, what, string(q.Head), body, q.Function)
	}
	if err == nil {
		r.Head, r.Body, err = s.check(q, out, limit, start)
	}
	if err == nil {
		err = s.jobs(limit, start)
	}
	if err == nil || err.Kind == Code || err.Kind == Answer {
		// Its own time: what an error left of the other can be little.
		var bad *Error
		if r.Log, bad = s.log(limit, time.Now()); bad != nil {
			err = bad
		}
	}
	if s.desk.lost != "" && !q.Dry {
		r.Log = append(r.Log, s.desk.lost)
	}
	if err != nil {
		r.Head, r.Body = nil, nil
	} else if did := s.desk.end(); !q.Dry {
		r.Starts, did.Starts = did.Starts, nil
		r.did = did
	}
	r.Err = err
	return r
}

// jobs runs what the script gave to promises. Nobody waits for it, but it
// would stay and fill the memory.
func (s *script) jobs(limit time.Duration, start time.Time) *Error {
	s.vm.SetEvalTimeout(max(limit-time.Since(start), time.Nanosecond))
	_, err := s.vm.ExecutePendingJobs()
	if e := s.failed(err, start, limit); e != nil && e.Kind != Code {
		return e
	}
	return nil
}

// check reads what prelude.js gave back. Nothing in it is believed.
func (s *script) check(q question, out string, limit time.Duration, start time.Time) ([]byte, *string, *Error) {
	if len(out) > headLimit {
		return nil, nil, &Error{Kind: Answer, Message: "the answer is too long"}
	}
	var g given
	if err := json.Unmarshal([]byte(out), &g); err != nil {
		return nil, nil, &Error{Kind: Answer, Message: "the answer cannot be read"}
	}
	if g.Wrong != "" {
		return nil, nil, &Error{Kind: Answer, Message: g.Wrong}
	}
	if q.Function == OnConnection || q.Function == OnCall || event(q.Function) || g.Block {
		return []byte(out), nil, nil
	}
	if g.Same {
		return []byte(out), nil, nil
	}
	if q.Body == nil && !g.Reply {
		return nil, nil, &Error{Kind: Answer, Message: "this body cannot be changed: it is too long or not text"}
	}
	most := 2 * s.limits.Body
	v, bad := s.value(limit, start, "body", most)
	if bad != nil {
		return nil, nil, bad
	}
	body, ok := v.(string)
	if !ok || len(body) > most {
		return nil, nil, &Error{Kind: Answer, Message: "the new body is too long"}
	}
	return []byte(out), &body, nil
}

// log takes the lines written since the last time.
func (s *script) log(limit time.Duration, start time.Time) ([]string, *Error) {
	text, err := s.call(limit, start, "log")
	return splitLog(text), err
}

// splitLog makes lines of what prelude.js keeps as the log.
func splitLog(text string) []string {
	if text == "" {
		return nil
	}
	text = text[:min(len(text), logLines*logWidth)]
	out := strings.SplitN(strings.TrimSuffix(text, "\x00"), "\x00", logLines+1)
	out = out[:min(len(out), logLines)]
	for i, l := range out {
		// A copy, or one line would keep the whole text.
		out[i] = strings.Clone(strings.ToValidUTF8(l[:min(len(l), logWidth)], "\uFFFD"))
	}
	return out
}

// call calls prelude.js, which gives back text.
func (s *script) call(limit time.Duration, start time.Time, what string, args ...any) (string, *Error) {
	v, err := s.value(limit, start, what, args...)
	if err != nil {
		return "", err
	}
	text, ok := v.(string)
	if !ok {
		return "", crashed()
	}
	return text, nil
}

func (s *script) value(limit time.Duration, start time.Time, what string, args ...any) (any, *Error) {
	s.vm.SetEvalTimeout(max(limit-time.Since(start), time.Nanosecond))
	v, err := s.run.Call(quickjs.UndefinedValue, append([]any{what}, args...)...)
	if e := s.failed(err, start, limit); e != nil {
		return nil, e
	}
	return v, nil
}

// failed says what an error of the engine was. A call that took too long
// failed even without one: the engine's own functions stop in the middle and
// give back something wrong, which only the next step of the script notices.
func (s *script) failed(err error, start time.Time, limit time.Duration) *Error {
	if time.Since(start) >= limit {
		return &Error{Kind: Time, Message: "it took longer than " + strconv.FormatInt(limit.Milliseconds(), 10) + " ms"}
	}
	if err == nil {
		return nil
	}
	var e *quickjs.Error
	if !errors.As(err, &e) {
		return &Error{Kind: Code, Message: short(err.Error())}
	}
	switch {
	// Without memory for an error object the engine throws null.
	case e.Name == "InternalError" && e.Message == "out of memory", e.Name == "" && e.Error() == "null":
		return &Error{Kind: Memory, Message: "it used more memory than it may"}
	case e.Name == "InternalError" && e.Message == "interrupted":
		return &Error{Kind: Time, Message: "it took too long"}
	}
	out := &Error{Kind: Code, Message: short(e.Error()), Line: e.LineNumber, Column: e.ColumnNumber}
	if out.Line == 0 {
		out.Line, out.Column = place(e.Stack)
	}
	return out
}

func crashed() *Error { return &Error{Kind: Stopped, Message: "the engine stopped"} }

// short cuts a text that a script wrote.
func short(s string) string {
	const most = 500
	if len(s) <= most {
		return s
	}
	return strings.ToValidUTF8(s[:most], "") + "..."
}

// frame is a line of a stack: "    at name (<eval>:2:24)", or without a name
// "    at <eval>:4:1".
var frame = regexp.MustCompile(`^\s*at (?:(.*) \()?<eval>:(\d+):(\d+)\)?$`)

// place finds where in the code an error came from: the innermost call that
// is not one of prelude.js.
func place(stack string) (line, column int) {
	for l := range strings.Lines(stack) {
		m := frame.FindStringSubmatch(strings.TrimRight(l, "\n"))
		if m == nil || strings.HasPrefix(m[1], "snake_") {
			continue
		}
		line, _ = strconv.Atoi(m[2])
		column, _ = strconv.Atoi(m[3])
		if line > math.MaxInt32 || column > math.MaxInt32 {
			return 0, 0
		}
		return line, column
	}
	return 0, 0
}
