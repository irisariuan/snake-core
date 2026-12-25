package sitelist

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/content"
)

// Fake responses: Snake answers a request itself, and the site never gets it.
//
//	fake:example.com;body:Hello
//	fake[status=404]:example.com/api/user
//	fake[method=POST;delay=2s;header="X-Test: 1"]:example.com/api;body:'{"ok":true}'
//	fake[header="Set-Cookie: a=1; Path=/"]:example.com;text:id=7;body:"one\ntwo"
//
// The options are status= (200), type= (the Content-Type, else guessed from
// the body), header= and method= (both may stand there several times), param= and reqheader= (see edit.go), delay=,
// vars=true ({path} and others stand for parts of the request), as=base64 (for
// a body that is no text), and part=, regex= and app= as elsewhere. Values are
// written as everywhere, see Unquote. With ;text: it is for the requests that
// have the text. Of several lines for a request the first counts, and a drop:
// line before any.

const (
	fake     = "fake"
	maxDelay = content.MaxDelay

	asText   = "text"
	asBase64 = "base64"
)

const fakeExample = `fake[status=404]:example.com/api;body:"not here"`

var (
	errPartFake  = errors.New("behind the site goes ;text: and then ;body:, as in " + fakeExample)
	errFakeIn    = errors.New("a fake response is for what the device asks: leave in= out")
	errStatus    = errors.New("status must be a number from 200 to 599")
	errDelay     = errors.New("delay must be a time such as 500ms or 2s, one minute at most")
	errMethod    = errors.New("method must be one such as GET or POST")
	errHeader    = errors.New(`write a header as in header="X-Test: 1"`)
	errTypeTwice = errors.New("the Content-Type stands there twice")
	errAs        = errors.New("as must be text or base64")
	errBase64    = errors.New("the body is not base64")
	errNoBody    = errors.New("an answer with this status has no body")
	errFakeLine  = errors.New("a regular expression goes on one line: \\n stands for a new line")
	errFakeSite  = errors.New("write one site, with a path if you like, as in example.com/api")
)

const (
	wholeFake  = "apps that do not accept the certificate still get the site's own answer"
	noLocation = "a redirect needs to say where to: add header=\"Location: https://example.org/\""
	noJSON     = "the body is not valid JSON"
)

// fakeOptions are those that only fake: has.
type fakeOptions struct {
	content.Answer
	as string
}

// set reads an option; ok is false for one that is not among them.
func (o *fakeOptions) set(name, v string) (ok bool, err error) {
	switch name {
	case "status":
		n, err := strconv.Atoi(v)
		if err != nil || n < 200 || n > 599 {
			return true, errStatus
		}
		o.Status = n
	case "delay":
		o.Delay, err = readDelay(v)
	case "type", "header":
		k := "Content-Type"
		if name == "header" {
			var found bool
			if k, v, found = strings.Cut(v, ":"); !found {
				return true, errHeader
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		}
		if err := content.CheckHeader(k, v); err != nil {
			return true, err
		}
		k = http.CanonicalHeaderKey(k)
		if o.Header == nil {
			o.Header = http.Header{}
		}
		if k == "Content-Type" && o.Header[k] != nil {
			return true, errTypeTwice
		}
		o.Header[k] = append(o.Header[k], v)
	case "vars":
		o.Vars, err = truth(name, v)
	case "as":
		if o.as = strings.ToLower(v); o.as != asText && o.as != asBase64 {
			return true, errAs
		}
	default:
		return false, nil
	}
	return true, err
}

func truth(name, v string) (bool, error) {
	switch strings.ToLower(v) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("%s must be true or false, not %q", name, v)
}

// answer is the answer with the body of the line.
func (o fakeOptions) answer(body string, always bool) (a *content.Answer, warning string, err error) {
	a = &o.Answer
	a.Status, a.Always = cmp.Or(a.Status, http.StatusOK), always
	if o.as == asBase64 {
		b, err := base64.StdEncoding.DecodeString(body)
		if err != nil {
			return nil, "", errBase64
		}
		body = string(b)
	}
	a.Body = []byte(body)
	if len(body) > 0 && !content.HasBody(a.Status) {
		return nil, "", errNoBody
	}
	if a.Header == nil {
		a.Header = http.Header{}
	}
	t := a.Header.Get("Content-Type")
	if t == "" && len(body) > 0 {
		a.Header.Set("Content-Type", content.GuessType(a.Body, o.as == asBase64))
	}
	mt, _, _ := strings.Cut(strings.ToLower(t), ";")
	switch {
	case !a.Vars && !json.Valid(a.Body) && (strings.TrimSpace(mt) == "application/json" || t == "" && strings.HasPrefix(body, `{"`)):
		warning = noJSON
	case a.Status > 300 && a.Status < 309 && content.HasBody(a.Status) && a.Header.Get("Location") == "":
		warning = noLocation
	}
	return a, warning, nil
}

// Header is a header of an answer.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Fake is a fake: line in parts, for a form.
type Fake struct {
	// Site with its path, as in the line. "*": every site that is opened.
	Site    string   `json:"site"`
	Methods []string `json:"methods,omitempty"`
	// Params and ReqHeaders a request must have: "id=1", "X-Test: 1", or a name.
	Params     []string `json:"params,omitempty"`
	ReqHeaders []string `json:"req_headers,omitempty"`
	// Text a request must have, in Part of it ("": anywhere).
	Text  string   `json:"text,omitempty"`
	Part  string   `json:"part,omitempty"`
	Regex bool     `json:"regex,omitempty"`
	Apps  []string `json:"apps,omitempty"`

	Status int `json:"status"`
	// Type is the Content-Type; "": guessed.
	Type    string   `json:"type,omitempty"`
	Headers []Header `json:"headers,omitempty"`
	// Body is base64 with Binary.
	Body    string `json:"body,omitempty"`
	Binary  bool   `json:"binary,omitempty"`
	Vars    bool   `json:"vars,omitempty"`
	DelayMS int64  `json:"delay_ms,omitempty"`
	// Comment is what stands behind # at the end.
	Comment string `json:"comment,omitempty"`
}

// noteOf is a comment on one line, without its #.
func noteOf(s string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.Join(strings.Fields(s), " "), "#"))
}

// ReadFake cuts a fake: line in its parts. ok is false for any other line and
// one that cannot be read.
func ReadFake(line string) (f Fake, ok bool) {
	t, _, err := cut(line)
	if err != nil || t.Verb != fake {
		return f, false
	}
	if _, err := t.read(); err != nil {
		return f, false
	}
	o, err := t.options()
	if err != nil {
		return f, false
	}
	text, body, err := t.values(o.regex)
	if err != nil {
		return f, false
	}
	f = Fake{Site: strings.TrimSpace(t.Where.in(line)), Methods: o.methods, Text: text, Part: o.part, Regex: o.regex, Apps: o.apps,
		Status: cmp.Or(o.fake.Status, http.StatusOK), Vars: o.fake.Vars, DelayMS: (o.fake.Delay + time.Millisecond - 1).Milliseconds(), Body: body,
		Binary: o.fake.as == asBase64, Comment: noteOf(t.Comment.in(line))}
	for _, p := range t.Params { // in their order
		v, _ := Unquote(p.Value.in(line), false)
		switch p.Name {
		case "type":
			f.Type = v
		case "param":
			f.Params = append(f.Params, v)
		case "reqheader":
			f.ReqHeaders = append(f.ReqHeaders, v)
		case "header":
			k, v, _ := strings.Cut(v, ":")
			f.Headers = append(f.Headers, Header{strings.TrimSpace(k), strings.TrimSpace(v)})
		}
	}
	return f, true
}

// quoteBody is Quote with the marks that leave JSON and HTML readable. always:
// also where none are needed.
func quoteBody(v string, always bool) string {
	switch q := Quote(v); {
	case quoteMark(q[0]) && strings.Contains(v, `"`) && !strings.Contains(v, "'"):
		return "'" + strings.ReplaceAll(escape.Replace(v), `\"`, `"`) + "'"
	case always && !quoteMark(q[0]):
		return `"` + q + `"`
	default:
		return q
	}
}

// Line writes the line. An error says what is wrong with a part.
func (f Fake) Line() (string, error) {
	var o []string
	add := func(k, v string) { o = append(o, k+"="+Quote(v)) }
	if f.Status != 0 && f.Status != http.StatusOK {
		add("status", strconv.Itoa(f.Status))
	}
	if len(f.Methods) > 0 {
		add("method", strings.Join(f.Methods, ","))
	}
	for _, v := range f.Params {
		add("param", v)
	}
	for _, v := range f.ReqHeaders {
		add("reqheader", v)
	}
	if v := strings.TrimSpace(f.Type); v != "" {
		add("type", v)
	}
	for _, h := range f.Headers {
		if err := content.CheckHeader(h.Name, h.Value); err != nil {
			return "", err
		}
		add("header", h.Name+": "+h.Value)
	}
	if f.DelayMS != 0 {
		add("delay", strconv.FormatInt(f.DelayMS, 10)+"ms")
	}
	if f.Text != "" {
		if f.Part != "" {
			add("part", f.Part)
		}
		if f.Regex {
			add("regex", "true")
		}
	}
	for _, a := range f.Apps {
		add("app", a)
	}
	if f.Vars {
		add("vars", "true")
	}
	if f.Binary {
		add("as", asBase64)
	}
	line := fake
	if len(o) > 0 {
		line += "[" + strings.Join(o, ";") + "]"
	}
	site, note := strings.TrimSpace(f.Site), noteOf(f.Comment)
	line += ":" + site
	text := f.Text
	if text != "" {
		q := Quote(text)
		if f.Regex {
			q = quotePattern(text)
		}
		if note != "" && f.Body == "" && !quoteMark(q[0]) {
			q = `"` + q + `"` // a comment goes only behind those
		}
		if f.Regex {
			text, _ = Unquote(q, true) // the backslash before a " may be gone or new
		}
		line += ";text:" + q
	}
	if f.Body != "" {
		line += ";body:" + quoteBody(f.Body, note != "")
	}
	if strings.ContainsAny(line, "\r\n") {
		if strings.ContainsAny(site, "\r\n") {
			return "", errFakeSite
		}
		return "", errFakeLine
	}
	t, _, err := cut(line)
	switch {
	case err != nil:
		return "", err
	case t.Where.in(line) != site || t.Comment.To > 0:
		return "", errFakeSite
	}
	if _, err := t.read(); err != nil {
		return "", err
	}
	// Nothing of one part may have become another one.
	if g, ok := ReadFake(line); !ok || g.Text != text || g.Body != f.Body || len(g.Headers) != len(f.Headers) || !slices.Equal(g.Params, f.Params) || !slices.Equal(g.ReqHeaders, f.ReqHeaders) {
		return "", errFakeSite
	}
	if note != "" {
		line += " # " + note
	}
	return line, nil
}
