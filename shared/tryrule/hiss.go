package tryrule

import (
	"errors"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/interception"
)

// hissTab is a MITM tab in version 2 of the rules, for one request. What nobody
// knows here is as it is not known: on which network the device was, and the
// variables have the value that they are written with.
type hissTab struct {
	text  string
	rules *interception.Rules
	errs  []error
	at    interception.Conn
	star  *hiss.Set
}

func readHiss(o Options, host string) *hissTab {
	t := &hissTab{text: strings.Join(o.Lines, "\n")}
	star := o.Rules
	if star == nil { // a policy took the request, so "*" has it
		star, _ = hiss.Compile(host, hiss.Connections)
	}
	t.rules, t.errs = interception.CompileWith([]string{t.text}, star, o.Extensions)
	apps := config.HissApps(t.rules.Set())
	t.at = interception.Conn{Call: o.Call, Site: host, Device: o.App.Device, Facts: func(fact string, in map[string]*hiss.Node) (v hiss.Value, ok bool) {
		switch fact {
		case "app", "device", "group":
			return config.WhoFact(fact, in, o.App, apps)
		case "protocol":
			return hiss.Value{Kind: hiss.Word, Text: "tcp"}, true
		}
		return v, false
	}}
	return t
}

func (t *hissTab) opens() bool { return len(t.errs) == 0 && t.rules.Opens(t.at) }

func (t *hissTab) line(pos int) int { return strings.Count(t.text[:min(pos, len(t.text))], "\n") }

// lines says what each line is for, and adds the rules to try. after is how many
// other rules there are.
func (t *hissTab) lines(out []Line, q content.Request, answered bool, rules *[]*content.Rule, after int) {
	for i, l := range strings.Split(t.text, "\n") {
		if l = strings.TrimSpace(l); out[i].State == "" {
			if out[i].State = Other; l == "" || strings.HasPrefix(l, "#") || i == 0 {
				out[i].State = Blank
			}
		}
	}
	for _, err := range t.errs {
		at := 0
		var e *hiss.Error
		if errors.As(err, &e) {
			at = t.line(e.Pos)
		}
		if out[at].State != Wrong {
			out[at] = Line{State: Wrong, Error: err.Error()}
		}
	}
	if len(t.errs) > 0 {
		return // it is not used
	}
	site := &hiss.Case{Names: []string{t.at.Site}, NoVars: true, Ask: func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) { return t.at.Facts(fact, in) }}
	for _, r := range t.rules.Set().Rules {
		if i := t.line(r.Pos); out[i].State == Other && r.Covers(t.at.Site) && t.rules.Set().CouldFit(r, site) {
			if r.Out {
				out[i].State = Leaves
			} else if r.Does(hiss.Interception.Default) != nil {
				out[i].State = Opens
			}
		}
	}
	for _, r := range t.rules.For(t.at) {
		i := r.Index - 1
		if i < 0 || i >= len(out) {
			continue
		}
		asked := q
		if !answered && r.Direction == content.Download {
			asked.Status = content.AnyStatus
		}
		if !r.Applies(asked) {
			continue
		}
		if r.Action == content.Extension || r.Where == content.InMessage || !answered && r.Direction == content.Download && r.Action != content.Fake {
			if out[i].State != None {
				out[i].State = Untried
			}
			continue
		}
		out[i].State = None
		c := *r
		c.Index += after
		make, index := c.Make, c.Index
		c.Make = func(q content.Request) *content.Rule {
			x := make(q)
			if x == nil {
				return nil
			}
			n := *x
			n.Index = index
			if n.Slow != nil { // nobody waits here
				n.Slow = &content.Pace{}
			}
			if n.Fake != nil {
				a := *n.Fake
				a.Delay = 0
				n.Fake = &a
			}
			return &n
		}
		*rules = append(*rules, &c)
	}
}
