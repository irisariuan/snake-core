package sitelist

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/irisariuan/snake-core/shared/content"
)

// Fake responses: Snake answers a request itself, and the site never gets it.
//
//	fake:example.com;body:Hello
//	fake[status=404]:example.com/api/user
//	fake[method=POST;delay=2s;header=X-Test: 1]:example.com/api;body:{"ok":true}
//	fake[header="Set-Cookie: a=1; Path=/"]:example.com;text:id=7;body:{"id":7}
//
// The options are status= (200), type= (the Content-Type, else guessed from
// the body), header= and method= (both may stand there several times), delay=,
// vars=true ({path} and others stand for parts of the request), as= (how the
// body is written: text, escaped with \n and others, or base64), and part=,
// regex= and app= as elsewhere. A value with ; or a bracket in it stands
// between "". With ;text: it is for the requests that have the text. The body
// goes on to the end of the line. Of several lines for a request the first
// counts, and a drop: line before any.

const (
	fake     = "fake"
	maxDelay = content.MaxDelay

	asText    = "text"
	asEscaped = "escaped"
	asBase64  = "base64"
)

const fakeExample = `fake[status=404]:example.com/api;body:{"ok":false}`

var (
	errPartFake  = errors.New("behind the site goes ;text: and then ;body:, as in " + fakeExample)
	errFakeIn    = errors.New("a fake response is for what the device asks: leave in= out")
	errStatus    = errors.New("status must be a number from 200 to 599")
	errDelay     = errors.New("delay must be a time such as 500ms or 2s, one minute at most")
	errMethod    = errors.New("method must be one such as GET or POST")
	errHeader    = errors.New(`write a header as in header=X-Test: 1, or header="Set-Cookie: a=1; Path=/" with ; in it`)
	errQuote     = errors.New(`a value that begins with " ends with it`)
	errTypeTwice = errors.New("the Content-Type stands there twice")
	errAs        = errors.New("as must be text, escaped or base64")
	errBase64    = errors.New("the body is not base64")
	errNoBody    = errors.New("an answer with this status has no body")
	errFakeSpace = errors.New("there is an unusual space at the end: leave it out")
	errFakeText  = errors.New("the text to look for goes on one line, without spaces around it and without ;body: in it")
	errFakeSite  = errors.New("write one site, with a path if you like, as in example.com/api")
)

const (
	wholeFake  = "apps that do not accept the certificate still get the site's own answer"
	noLocation = "a redirect needs to say where to: add header=Location: https://example.org/"
	noJSON     = "the body is not valid JSON"
)

var (
	fakePart = regexp.MustCompile(`(?i);\s*(status|type|header|method|delay|vars|as)\s*=`)
	bodyRe   = regexp.MustCompile(`(?i);\s*body\s*:`)
	quoteIn  = strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	quoteEx  = strings.NewReplacer(`\\`, `\`, `\"`, `"`)
	bodyIn   = strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\t", `\t`, "\r", `\r`)
	bodyEx   = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\r`, "\r", `\s`, " ")
)

// unquote is a value without the "" around it.
func unquote(v string) (string, error) {
	if !strings.HasPrefix(v, `"`) {
		return v, nil
	}
	if closing(v) != len(v)-1 {
		return "", errQuote
	}
	return quoteEx.Replace(v[1 : len(v)-1]), nil
}

// closing is where the quoted text ends that s begins with (-1: nowhere).
func closing(s string) int {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

// cutFake finds ;text: and ;body: in the rest of a fake: line, at from.
func (p *Parts) cutFake(line string, from, to int) {
	body := func(at, end int) {
		p.HasTo, p.To = true, Span{at, end}
		p.With = trim(line, end, to)
	}
	if loc := bodyRe.FindStringIndex(line[from:to]); loc != nil && loc[0] == 0 {
		body(from, from+loc[1])
		return
	}
	p.HasText = true
	p.Key = Span{from, from + strings.IndexByte(line[from:to], ':') + 1}
	p.Text = trim(line, p.Key.To, to)
	if loc := bodyRe.FindStringIndex(line[p.Key.To:to]); loc != nil {
		p.Text = trim(line, p.Key.To, p.Key.To+loc[0])
		body(p.Key.To+loc[0], p.Key.To+loc[1])
	}
}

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
		d, err := time.ParseDuration(strings.ToLower(v))
		if err != nil || d < 0 || d > maxDelay {
			return true, errDelay
		}
		o.Delay = d
	case "method":
		for _, m := range strings.Split(v, ",") {
			if m = strings.ToUpper(strings.TrimSpace(m)); !httpguts.ValidHeaderFieldName(m) {
				return true, errMethod
			}
			if !slices.Contains(o.Methods, m) {
				o.Methods = append(o.Methods, m)
			}
		}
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
		if o.as = strings.ToLower(v); o.as != asText && o.as != asEscaped && o.as != asBase64 {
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

// answer is the answer with the body as it is written in the line.
func (o fakeOptions) answer(body string, always bool) (a *content.Answer, warning string, err error) {
	a = &o.Answer
	a.Status, a.Always = cmp.Or(a.Status, http.StatusOK), always
	switch o.as {
	case asEscaped:
		body = bodyEx.Replace(body)
	case asBase64:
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
	case strings.TrimSpace(mt) == "application/json" && !a.Vars && !json.Valid(a.Body):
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
func noteOf(s string) string { return strings.TrimLeft(strings.Join(strings.Fields(s), " "), " #") }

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
	f = Fake{Site: strings.TrimSpace(t.Where.in(line)), Methods: o.fake.Methods, Text: t.Text.in(line), Part: o.part, Regex: o.regex, Apps: o.apps,
		Status: cmp.Or(o.fake.Status, http.StatusOK), Vars: o.fake.Vars, DelayMS: (o.fake.Delay + time.Millisecond - 1).Milliseconds(), Body: t.With.in(line),
		Comment: noteOf(t.Comment.in(line))}
	switch o.fake.as {
	case asEscaped:
		f.Body = bodyEx.Replace(f.Body)
	case asBase64:
		f.Binary = true
	}
	for _, p := range t.Params { // in their order
		v, _ := unquote(p.Value.in(line))
		switch p.Name {
		case "type":
			f.Type = v
		case "header":
			k, v, _ := strings.Cut(v, ":")
			f.Headers = append(f.Headers, Header{strings.TrimSpace(k), strings.TrimSpace(v)})
		}
	}
	return f, true
}

// Line writes the line. An error says what is wrong with a part. A comment
// goes on a line of its own in front when the text or the body, which go on
// to the end of the line, would take it in.
func (f Fake) Line() (string, error) {
	var o []string
	add := func(k, v string) {
		if strings.ContainsAny(v, `;[]"`) || strings.TrimSpace(v) != v {
			v = `"` + quoteIn.Replace(v) + `"`
		}
		o = append(o, k+"="+v)
	}
	if f.Status != 0 && f.Status != http.StatusOK {
		add("status", strconv.Itoa(f.Status))
	}
	if len(f.Methods) > 0 {
		add("method", strings.Join(f.Methods, ","))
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
	body := f.Body
	switch {
	case f.Binary:
		add("as", asBase64)
	case strings.ContainsAny(body, "\n\r") || strings.TrimSpace(body) != body:
		add("as", asEscaped)
		// The spaces around it would be taken for those of the line.
		in := strings.TrimSpace(body)
		at := strings.Index(body, in)
		spaces := func(s string) string { return strings.ReplaceAll(bodyIn.Replace(s), " ", `\s`) }
		body = spaces(body[:at]) + bodyIn.Replace(in) + spaces(body[at+len(in):])
	}
	line := fake
	if len(o) > 0 {
		line += "[" + strings.Join(o, ";") + "]"
	}
	site := strings.TrimSpace(f.Site)
	line += ":" + site
	if f.Text != "" {
		line += ";text:" + f.Text
	}
	if body != "" {
		line += ";body:" + body
	}
	if strings.ContainsAny(line, "\r\n") {
		return "", errFakeText
	}
	t, _, err := cut(line)
	switch {
	case strings.TrimSpace(line) != line: // reading it would leave that out
		return "", errFakeSpace
	case err != nil:
		return "", err
	case t.Where.in(line) != site || t.Comment.To > 0:
		return "", errFakeSite
	}
	if _, err := t.read(); err != nil {
		return "", err
	}
	// Nothing of one part may have become another one.
	if g, ok := ReadFake(line); !ok || g.Text != f.Text || g.Body != f.Body || len(g.Headers) != len(f.Headers) {
		return "", errFakeText
	}
	switch note := noteOf(f.Comment); {
	case note == "":
	case f.Text == "" && body == "":
		line += " # " + note
	default:
		line = "# " + note + "\n" + line
	}
	return line, nil
}
