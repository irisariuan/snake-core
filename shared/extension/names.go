package extension

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	hiss "github.com/irisariuan/snake-hiss"

	"github.com/irisariuan/snake-hiss/match"
)

// Names that an extension adds to the language of the rules (Hiss), also in
// lines at the top of its code:
//
//	// @function over_limit(minutes: number): boolean
//	// @trigger lesson_done(subject: text)
//
// A rule that uses the function gives it what it asks for (Host.Call). It is
// code of the same name, and works out an answer as function connection does, in
// the same script. A trigger starts rules, and the script says when, with
// start("lesson_done", "maths"): only while it looks at the traffic of a device,
// as rules are passive and what they change is that device's.

const (
	functionsMost = 16
	triggersMost  = 8
	// startsMost is how many triggers one call can start, startText the longest
	// text that goes with one, in letters. aMinute is for all calls.
	startsMost = 4
	startText  = 200
	// answerText is the longest text a declared function answers with, in letters.
	answerText = 1024
)

// Start is a trigger that an extension started.
type Start struct {
	Trigger string `json:"trigger"` // as the code names it
	Text    string `json:"text,omitempty"`
}

// lost says why triggers of a call were not started.
type lost int

const (
	lostText lost = 1 << iota
	lostMany
	lostMinute
)

var whyLost = []struct {
	lost
	text string
}{
	{lostText, fmt.Sprintf("a trigger was not started: its text has %d letters at most, in one line", startText)},
	{lostMany, fmt.Sprintf("a trigger was not started: one call can start %d at most", startsMost)},
	{lostMinute, fmt.Sprintf("it started more than %d triggers in a minute: the others are lost", aMinute)},
}

// Given is an argument of a declared function: its values, none for nothing.
type Given []hiss.Value

// Called is the answer of a declared function.
type Called struct {
	Value hiss.Value
	// Watched: it only watches, so the rule counts as if it were not there.
	// There is no Value then.
	Watched bool
}

// taken are names that no function of the code can have, or that would be found
// without one. Names are in small letters.
var taken = strings.Fields(`await break case catch class const continue debugger default delete do else enum
	export extends false finally for function if implements import in instanceof interface let new null package
	private protected public return static super switch this throw true try typeof var void while with yield
	arguments constructor eval escape unescape undefined log notes reply storage shared start network send`)

var declareLine = regexp.MustCompile(`^//[ \t]*@(function|trigger)(?:[ \t]+(.*))?$`)

// Declares reads which names code adds to the rules. As with Wishes, the error is
// of the first line that is wrong, and the others are given all the same.
func Declares(code string) (out []*hiss.Declared, err *Error) {
	functions_, triggers := 0, 0
	for i, l := range head(code) {
		m := declareLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		d, bad := hiss.Declare(m[2], m[1] == "trigger")
		switch {
		case bad != nil:
		case !d.Trigger && slices.Contains(functions, d.Name):
			bad = fmt.Errorf("Snake calls the function %s by itself: choose another name", d.Name)
		case !d.Trigger && slices.Contains(taken, d.Name):
			bad = fmt.Errorf("%s already means something in JavaScript or in Snake: choose another name", d.Name)
		case slices.ContainsFunc(out, func(o *hiss.Declared) bool { return o.Name == d.Name }):
			bad = fmt.Errorf("%s is there twice", d.Name)
		case d.Trigger && triggers == triggersMost:
			bad = fmt.Errorf("an extension can have %d triggers at most", triggersMost)
		case !d.Trigger && functions_ == functionsMost:
			bad = fmt.Errorf("an extension can have %d functions for rules at most", functionsMost)
		}
		if bad != nil {
			if err == nil {
				err = &Error{Kind: Code, Message: bad.Error(), Line: i + 1, Column: 1}
			}
			continue
		}
		if out = append(out, d); d.Trigger {
			triggers++
		} else {
			functions_++
		}
	}
	return out, err
}

func declared(all []*hiss.Declared, name string, trigger bool) *hiss.Declared {
	for _, d := range all {
		if d.Name == name && d.Trigger == trigger {
			return d
		}
	}
	return nil
}

// asksOf says what functions that an extension declares are told: each gets the
// connection, and one that takes a text can be given a part of a page.
func asksOf(all []*hiss.Declared) (sites, contents bool) {
	for _, d := range all {
		if d.Trigger {
			continue
		}
		sites = true
		contents = contents || slices.ContainsFunc(d.Params, func(p hiss.DeclaredParam) bool { return p.Kind == hiss.Text || p.Kind == hiss.Site })
	}
	return sites, contents
}

// calling is what a declared function is asked, for prelude.js.
type calling struct {
	Name   string     `json:"name"`
	Of     Connection `json:"of"`
	Args   []any      `json:"args"`
	Result string     `json:"result"` // typeof
}

var resultTypes = map[hiss.Kind]string{hiss.Bool: "boolean", hiss.Number: "number", hiss.Text: "string"}

var errGiven = &Error{Kind: NoFunction, Message: "the extension takes other values than the rule gives it"}

// callQuestion is the question for d. What does not fit its declaration, as when
// the code changed since the rule was written, is no question.
func callQuestion(d *hiss.Declared, c Connection, args []Given) (question, *Error) {
	if len(args) != len(d.Params) {
		return question{}, errGiven
	}
	if c.Names == nil {
		c.Names = []string{}
	}
	if c.Apps == nil {
		c.Apps = []string{}
	}
	q := calling{Name: d.Name, Of: c, Args: []any{}, Result: resultTypes[d.Result]}
	for i, a := range args {
		p := d.Params[i]
		if len(a) == 0 {
			if p.Default != nil || !p.Left && !p.Type.None {
				return question{}, errGiven
			}
			q.Args = append(q.Args, nil)
			continue
		}
		if len(a) > 1 && !p.Type.Many {
			return question{}, errGiven
		}
		all := []any{}
		for _, v := range a {
			x, ok := forScript(v, p.Kind)
			if !ok {
				return question{}, errGiven
			}
			all = append(all, x)
		}
		if p.Type.Many {
			q.Args = append(q.Args, all)
		} else {
			q.Args = append(q.Args, all[0])
		}
	}
	return question{Function: OnCall, declared: d.Name, Head: encode(q)}, nil
}

// forScript is a value as a script gets it: a time as "22:30", a length of time
// in milliseconds, a speed in bytes a second.
func forScript(v hiss.Value, k hiss.Kind) (any, bool) {
	if v.List != nil || v.Range || v.Kind != k && !(k == hiss.Site && v.Kind == hiss.Text) || math.IsInf(v.Num, 0) || math.IsNaN(v.Num) {
		return nil, false
	}
	switch k {
	case hiss.Text, hiss.Site:
		return v.Text, true
	case hiss.Bool:
		return v.Num != 0, true
	case hiss.Time:
		return v.String(), true
	case hiss.Long:
		return v.Num * 1000, v.Num >= 0 // below is forever
	}
	return v.Num, true
}

// readCalled reads the answer of d.
func readCalled(d *hiss.Declared, r reply) (v hiss.Value, _ *Error) {
	var g struct {
		Value json.RawMessage `json:"value"`
	}
	if len(r.Head) > headLimit || json.Unmarshal(r.Head, &g) != nil {
		return v, crashed()
	}
	v.Kind = d.Result
	var err error
	switch d.Result {
	case hiss.Bool:
		var b bool
		if err = json.Unmarshal(g.Value, &b); b {
			v.Num = 1
		}
	case hiss.Number:
		err = json.Unmarshal(g.Value, &v.Num)
	case hiss.Text:
		if err = json.Unmarshal(g.Value, &v.Text); utf8.RuneCountInString(v.Text) > answerText {
			return hiss.Value{}, &Error{Kind: Answer, Message: fmt.Sprintf("the text it answered with is too long: at most %d letters", answerText)}
		}
	}
	if err != nil || string(g.Value) == "null" {
		return hiss.Value{}, crashed() // prelude.js never says this
	}
	return v, nil
}

// Call asks a function that an extension declares for the rules. args are all that
// it declares, in that order, with what goes there when a rule leaves one out.
// Every error means that there is no answer, one of the kind NoFunction too: the
// code can change after a rule was written.
func (h *Host) Call(name, function string, c Connection, args []Given) (Called, error) {
	return h.call(name, function, c, args, true)
}

// LookCall is to Call what Look is to Connection.
func (h *Host) LookCall(name, function string, c Connection, args []Given) (Called, error) {
	return h.call(name, function, c, args, false)
}

func (h *Host) call(name, function string, c Connection, args []Given, counts bool) (Called, error) {
	h.mu.Lock()
	k := h.have[match.ExtensionKey(name)]
	if k == nil {
		h.mu.Unlock()
		return Called{}, missing().Err
	}
	d, watches := declared(k.declares, function, false), k.watching()
	h.mu.Unlock()
	if d == nil {
		return Called{Watched: watches}, unasked(watches, noFunction(short(function)))
	}
	if h.zone.Load() != nil {
		c.At(h.Here(h.now()))
	}
	q, bad := callQuestion(d, c, args)
	if bad != nil {
		return Called{Watched: watches}, unasked(watches, bad)
	}
	q.Dry = !counts
	var v hiss.Value
	watched, err := h.ask(name, 0, q, counts, func(r reply, _ bool) (e *Error) {
		v, e = readCalled(d, r)
		return e
	})
	if watched {
		if err == nil && counts {
			said := v.String()
			if v.Kind == hiss.Text {
				said = strconv.Quote(v.Text)
				if r := []rune(v.Text); len(r) > 100 { // leaves room for the site
					said = strconv.Quote(string(r[:100])) + "..."
				}
			}
			h.would(name, "answer "+d.Name+" with "+said+" for "+c.site())
		}
		return Called{Watched: true}, nil
	}
	if err != nil {
		return Called{}, err
	}
	return Called{Value: v}, nil
}

// unasked is err, unless the extension only watches: that changes nothing.
func unasked(watches bool, err *Error) error {
	if watches {
		return nil
	}
	return err
}

// started are the triggers that a call started, as far as their switches are on.
func (h *Host) started(name string, r reply, watches bool) (out []Start) {
	all, lost := r.Starts, r.Lost
	if len(all) == 0 && lost == 0 {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	k := h.have[match.ExtensionKey(name)]
	if k == nil || len(all) > startsMost {
		return nil
	}
	h.minute(k)
	for _, s := range all {
		if !slices.Contains(k.access.Triggers, s.Trigger) || !startable(s.Text) {
			continue // only a process that was taken over
		}
		if k.starts++; k.starts > aMinute {
			lost |= lostMinute
			break
		}
		if watches {
			k.would(h, "start the trigger "+s.Trigger+" with "+strconv.Quote(s.Text))
			continue
		}
		out = append(out, s)
	}
	for _, why := range whyLost {
		if lost&^k.unstarted&why.lost != 0 { // each once in a minute
			k.write(Line{Time: h.now(), Text: why.text, Problem: true})
		}
	}
	k.unstarted |= lost
	return out
}

func startable(text string) bool {
	return utf8.ValidString(text) && utf8.RuneCountInString(text) <= startText && !strings.ContainsFunc(text, func(r rune) bool {
		return unicode.In(r, unicode.Cc, unicode.Zl, unicode.Zp, unicode.Bidi_Control)
	})
}

// start is what a script wants to start, and whether it does. What is too much is
// lost, and the log says so: a page that the text is from could otherwise make
// the whole call fail.
func (d *desk) start(name, text string) (bool, error) {
	switch {
	case !d.open || !traffic(d.function):
		return false, errors.New("a trigger can only be started in connection, request, answer or websocket, while there is traffic of a device")
	case !slices.Contains(d.access.Triggers, name):
		return false, nil
	case !startable(text):
		d.lost |= lostText
		return false, nil
	case len(d.starts) >= startsMost:
		d.lost |= lostMany
		return false, nil
	}
	d.starts = append(d.starts, Start{name, text})
	return true, nil
}

// traffic says whether a function looks at what a device does now.
func traffic(function string) bool {
	return function == OnConnection || function == OnRequest || function == OnAnswer || function == OnWebSocket
}
