// Package tryrule tries rules of HTTPS interception on a request that the live
// viewer kept, and its answer: what they would have done, shown before they are
// used. The rules go through the same code as those of real traffic (package
// inspect), but on a copy of the messages: nothing is sent, nothing is asked,
// and neither the viewer nor the counters learn of it.
package tryrule

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/inspect"
	"github.com/irisariuan/snake-core/shared/parsed"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// Options say what to try.
type Options struct {
	// Content are the content rules, which come first. Their Index is their
	// place, from 1. For App they are chosen already.
	Content []*content.Rule
	// Count is how many content rules there are, also those not in Content.
	Count int
	// Lines are those of a list of sites, all of them: together they say
	// whether the site is opened.
	Lines []string
	// Sites are the rules for sites of the policy that they are of
	// (config.Config.NamedSites). nil: not known, and "*" has the site, as a
	// policy took the request.
	Sites []string
	// Covers reports whether app= of a line is for the app that made the
	// request.
	Covers func(apps []string) bool
	// Most is how much of a body is used.
	Most int

	// For Lines in version 2: Rules are the policy's rules for connections (nil:
	// not known), and App made the request.
	Rules *hiss.Set
	App   config.App
	// Extensions are those whose functions they can use (ask.Names), and Call asks
	// one of these; nil: none has an answer.
	Extensions hiss.Extensions
	Call       func(q *hiss.Call) ruleset.Told
}

// What became of a line.
const (
	Matched   = "matched"
	None      = "none"      // it is for the request, but does not find its text
	Unreached = "unreached" // or another one blocked or answered first
	Other     = "other"     // it is for other requests
	OtherApp  = "other_app"
	Opens     = "opens"   // it has the site opened
	Leaves    = "leaves"  // it has the site left alone
	Untried   = "untried" // extensions and messages of a WebSocket
	Wrong     = "wrong"
	Blank     = "blank"
)

// Line is what became of a line or a content rule.
type Line struct {
	State string `json:"state"`
	Count int    `json:"count,omitempty"`
	Error string `json:"error,omitempty"`
}

// Result is what the rules would have done.
type Result struct {
	Lines   []Line `json:"lines"`
	Content []Line `json:"content,omitempty"` // Options.Count of them
	// Opened: the lines have the site opened. Without that none is used.
	Opened bool `json:"opened"`
	// Blocked is "upload" or "download", as Event.Blocked. Faked: a rule
	// answers.
	Blocked string          `json:"blocked,omitempty"`
	Faked   bool            `json:"faked,omitempty"`
	Changes []parsed.Change `json:"changes,omitempty"`
	// Request and Answer say what is known of the bodies: "" for all,
	// inspect.BodyCut for the start, inspect.BodyMissing for nothing.
	Request string `json:"request,omitempty"`
	Answer  string `json:"answer,omitempty"`
	// NoAnswer: there is none by the site, so rules for it were not tried.
	NoAnswer bool `json:"no_answer,omitempty"`
	// Long: the rules write more than is tried. What they found after that
	// stayed as it was.
	Long bool `json:"long,omitempty"`
}

// Try tries the rules on the event id of a hub.
func Try(h *inspect.Hub, id uint64, o Options) (Result, error) {
	ev, req, answer, answered, err := h.Came(id, o.Most)
	if err != nil {
		return Result{}, err
	}
	u, err := url.Parse(req.URL)
	if err != nil {
		return Result{}, errAddress
	}
	host := strings.ToLower(strings.TrimSuffix(ev.Host, "."))
	var in *hissTab
	if config.IsHiss(o.Lines) {
		in = readHiss(o, host)
	}
	list := sitelist.CompileFor(o.Lines, o.Sites)
	star := o.Sites == nil || sitelist.CompileFor([]string{sitelist.All}, o.Sites).Covers(host)
	opened := list.Covers(host) || star && sitelist.HasNamed(o.Lines) && !list.Excludes(host)
	if in != nil {
		opened = in.opens()
	}
	out := Result{Lines: make([]Line, len(o.Lines)), Content: make([]Line, o.Count), Opened: opened, Request: req.State}
	if out.NoAnswer = !answered; answered {
		out.Answer = answer.State
	}
	q := content.Request{Host: host, Path: u.Path, Method: req.Method, Status: answer.Status,
		Query: content.ParseQuery(u.RawQuery), Header: headers(req.Headers), Answer: headers(answer.Headers)}
	if q.Path == "" {
		q.Path = "/"
	}
	if v := q.Header["User-Agent"]; len(v) == 1 && v[0] == "" {
		delete(q.Header, "User-Agent") // as Exchange.Request: the app sent none
	}

	var rules []*content.Rule
	for i := range out.Content {
		out.Content[i].State = Other
	}
	for _, r := range o.Content {
		if r.Index < 1 || r.Index > o.Count {
			continue
		}
		if r.Applies(q) {
			out.Content[r.Index-1].State = None
		}
		rules = append(rules, r)
	}
	if in != nil {
		q.URL = u
		in.lines(out.Lines, q, answered, &rules, o.Count)
	} else {
		for i, l := range o.Lines {
			out.Lines[i] = read(l, host, star, q, answered, o.Covers, &rules, o.Count+i+1)
		}
	}
	if !out.Opened || len(rules) == 0 {
		return out, nil
	}
	t := try{most: o.Most, rules: rules, host: ev.Host, proto: ev.Proto, socket: ev.WebSocket}
	if err := t.run(u, req, answer, answered); err != nil {
		return Result{}, err
	}
	out.Blocked, out.Faked, out.Long = t.ev.Blocked, t.ev.Faked, t.long
	for _, m := range t.ev.Matches {
		at := out.Content
		i := m.Index - 1
		if i >= o.Count {
			at, i = out.Lines, i-o.Count
		}
		if i >= len(at) {
			continue
		}
		at[i].State = Matched
		at[i].Count += m.Count
	}
	if out.Blocked != "" || out.Faked {
		for _, at := range [][]Line{out.Lines, out.Content} {
			for i := range at {
				if at[i].State == None {
					at[i].State = Unreached
				}
			}
		}
	}
	if out.Blocked == "" {
		out.Changes = parsed.Compare("request", req.Shown(), t.request.Shown())
		if t.answered {
			out.Changes = append(out.Changes, parsed.Compare("answer", answer.Shown(), t.answer.Shown())...)
		}
	}
	return out, nil
}

var errAddress = errors.New("the address of this request cannot be read")

// read says what a line is for (star: "*" has the site), and adds its rules to those to try.
func read(line, host string, star bool, q content.Request, answered bool, covers func([]string) bool, rules *[]*content.Rule, index int) Line {
	l, err := sitelist.Read(line)
	switch {
	case err != nil:
		return Line{State: Wrong, Error: err.Error()}
	case l.Blank:
		return Line{State: Blank}
	case l.Named && star:
		return Line{State: Opens}
	case l.Named:
		return Line{State: Other}
	case l.Action == nil:
		p := l.Pattern
		not := p.Negate
		p.Negate = false
		switch {
		case !p.Match(host):
			return Line{State: Other}
		case not:
			return Line{State: Leaves}
		}
		return Line{State: Opens}
	}
	state := Other
	for _, r := range l.Action.Rules {
		asked := q
		if !answered && r.Direction == content.Download {
			asked.Status = content.AnyStatus
		}
		if !r.Applies(asked) {
			continue
		}
		if r.Action == content.Extension || r.Where == content.InMessage || !answered && r.Direction == content.Download && r.Action != content.Fake {
			if state == Other {
				state = Untried
			}
			continue
		}
		state = None
		c := *r
		c.Index = index
		// Nobody waits here.
		if c.Slow != nil {
			c.Slow = &content.Pace{}
		}
		if c.Fake != nil {
			a := *c.Fake
			a.Delay = 0
			c.Fake = &a
		}
		if len(l.Action.Apps) == 0 || covers != nil && covers(l.Action.Apps) {
			*rules = append(*rules, &c)
		}
	}
	if state != Other && len(l.Action.Apps) > 0 && (covers == nil || !covers(l.Action.Apps)) {
		return Line{State: OtherApp}
	}
	return Line{State: state}
}

// try is one run of the rules.
type try struct {
	most        int
	rules       []*content.Rule
	host, proto string
	socket      bool // the answer is the beginning of a WebSocket

	ev              inspect.Event
	request, answer inspect.Side
	answered        bool // there is an answer, the site's or a rule's
	long            bool
}

func (t *try) run(u *url.URL, came, answer inspect.Side, answered bool) error {
	// A short text in place of each letter of a long body would be more than a
	// phone has memory for.
	spare := &atomic.Int64{}
	spare.Store(int64(t.most))
	for i, r := range t.rules {
		c := *r
		c.Spare = spare
		if make := c.Make; make != nil {
			c.Make = func(q content.Request) *content.Rule {
				r := make(q)
				if r != nil {
					r.Spare = spare
				}
				return r
			}
		}
		t.rules[i] = &c
	}
	short := func(s *inspect.Side) {
		if spare.Load() < 0 {
			s.State = inspect.BodyCut
		}
	}
	hub := &inspect.Hub{KeepAll: true}
	hub.SetContent(true)
	defer hub.SetContent(false) // its timer
	x := inspect.Begin(inspect.Options{Hub: hub, Host: t.host, Proto: t.proto, Plain: u.Scheme == "http", Rules: t.rules, AllEncodings: true, Decoder: undone})
	req := &http.Request{Method: came.Method, URL: &url.URL{Scheme: u.Scheme, Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery, ForceQuery: u.ForceQuery},
		Host: t.host, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: headers(came.Headers)}
	req.Body, req.ContentLength = body(came)
	defer func() { req.Body.Close() }()

	t.request, t.answer = came, answer
	var resp *http.Response
	blocked := x.Request(req, t.host)
	if !blocked {
		var err error
		if resp, err = x.Fake(req, t.host); err != nil && !errors.Is(err, inspect.ErrBlocked) {
			return err
		} else if err != nil {
			blocked = true
		}
	}
	if !blocked && resp == nil {
		text, err := io.ReadAll(req.Body)
		if blocked = errors.Is(err, inspect.ErrBlocked); !blocked {
			t.request.Body = passed(came, text, req.Header)
			short(&t.request)
		}
	}
	if resp == nil && answered && !blocked {
		resp = &http.Response{StatusCode: answer.Status, Status: strconv.Itoa(answer.Status), Proto: req.Proto, ProtoMajor: 1, ProtoMinor: 1,
			Request: req, Header: headers(answer.Headers)}
		if resp.Body, resp.ContentLength = body(answer); t.socket {
			resp.Body, resp.ContentLength = http.NoBody, 0
		}
	} else if resp != nil {
		answer = inspect.Side{} // a rule's own, none of it was the site's
	}
	if resp != nil && !blocked {
		t.answered = true
		if blocked = x.Response(resp, t.host); !blocked {
			text, err := io.ReadAll(resp.Body)
			if blocked = errors.Is(err, inspect.ErrBlocked); !blocked {
				t.answer.Body = passed(answer, text, resp.Header)
				short(&t.answer)
			}
		}
		_ = resp.Body.Close()
	}
	x.Finish(nil)
	t.long = spare.Load() < 0
	for _, id := range hub.Has(nil) {
		t.ev, _ = hub.Event(id)
	}
	sent := t.ev.Request(false)
	t.request.Method, t.request.Headers = sent.Method, sent.Headers
	if t.ev.Went != "" {
		t.request.URL = sent.URL
	}
	if t.answered {
		t.answer.Status, t.answer.Headers = t.ev.Status, t.ev.RespHeaders
		if t.ev.Faked {
			t.answer.State = ""
		}
	}
	return nil
}

func headers(lines []string) http.Header {
	h := http.Header{}
	for _, l := range lines {
		name, v, _ := strings.Cut(l, ": ")
		h.Add(name, v)
	}
	return h
}

// body is a message's body as it was sent. What was kept of it is without its
// encoding, but which rules can look at it goes by that.
func body(s inspect.Side) (io.ReadCloser, int64) {
	if s.Body == "" {
		return http.NoBody, 0
	}
	var b bytes.Buffer
	var w io.WriteCloser
	switch strings.ToLower(strings.TrimSpace(s.Header("content-encoding"))) {
	case "gzip", "x-gzip":
		w = gzip.NewWriter(&b)
	case "deflate":
		w = zlib.NewWriter(&b)
	default: // any other goes through undone
		return io.NopCloser(strings.NewReader(s.Body)), int64(len(s.Body))
	}
	_, _ = io.WriteString(w, s.Body)
	_ = w.Close()
	return io.NopCloser(&b), int64(b.Len())
}

// undone is the content.Decoder of bodies that are decompressed already, for
// the encodings a device or a router could have undone.
func undone(encoding string, r io.Reader) io.ReadCloser {
	if !slices.Contains([]string{"br", "zstd"}, encoding) {
		return nil
	}
	if r == nil {
		return io.NopCloser(strings.NewReader(""))
	}
	return io.NopCloser(r)
}

// passed is the text of a body that the rules let through. One that they did
// not change still has its encoding.
func passed(s inspect.Side, b []byte, h http.Header) string {
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))) {
	case "gzip", "x-gzip", "deflate":
		return s.Body
	}
	return string(b)
}
