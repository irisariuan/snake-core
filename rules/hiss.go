package rules

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/config"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/convert"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Kinds of a Part that only version 2 of the rules (Hiss) has. An editor that
// does not know one leaves it plain.
const (
	Text     = "text"     // "..."
	Escape   = "escape"   // \n in a text
	Variable = "variable" // $guests, and where it is made
	Function = "function" // ads_of( )
	Type     = "type"     // site, text
	Trigger  = "trigger"  // connect
	Fact     = "fact"     // port
	Action   = "action"   // drop
	Argument = "argument" // for:
	Mistake  = "mistake"  // what cannot be read at all
)

// Rule is the kind of a line of Hiss that says something.
const Rule = "rule"

var hissKinds = map[string]string{
	hiss.SpanComment: Comment, hiss.SpanKeyword: Keyword, hiss.SpanSign: Operator, hiss.SpanSite: Domain, hiss.SpanAddress: Number,
	hiss.SpanRegex: Regex, hiss.SpanValue: Number, hiss.SpanText: Text, hiss.SpanEscape: Escape, hiss.SpanName: Variable,
	hiss.SpanFunction: Function, hiss.SpanType: Type, hiss.SpanTrigger: Trigger, hiss.SpanFact: Fact, hiss.SpanAction: Action,
	hiss.SpanArgument: Argument, hiss.SpanMistake: Mistake,
}

func placeOf(mode string) *hiss.Place {
	if mode == ModeIntercept {
		return hiss.Interception
	}
	return hiss.Connections
}

// checkHiss is Check for a text in Hiss.
func checkHiss(text string, o Options) Result {
	place := placeOf(o.Mode)
	raw := strings.Split(text, "\n")
	res := Result{Lines: make([]Line, len(raw))}
	starts := make([]int, len(raw))
	at := 0
	for i, l := range raw {
		starts[i] = at
		at += len(l) + 1
		res.Lines[i] = Line{Line: i + 1, Kind: Blank, Parts: []Part{}}
		switch t := strings.TrimSpace(strings.TrimPrefix(l, "\ufeff")); {
		case strings.HasPrefix(t, "#"):
			res.Lines[i].Kind = Note
		case t != "":
			res.Lines[i].Kind = Rule
		}
	}
	// lines calls f with each line that a stretch of the text is on.
	lines := func(from, to int, f func(ln *Line, l string, a, b int)) {
		i, found := slices.BinarySearch(starts, from)
		if !found {
			i--
		}
		for ; i < len(raw) && (starts[i] < to || starts[i] <= from); i++ {
			l := strings.TrimSuffix(raw[i], "\r")
			f(&res.Lines[i], l, min(max(from-starts[i], 0), len(l)), min(to-starts[i], len(l)))
		}
	}
	for _, s := range hiss.Spans(text, place) {
		kind, ok := hissKinds[s.Kind]
		if !ok {
			continue
		}
		lines(s.Start, s.End, func(ln *Line, l string, a, b int) {
			if kind == Domain && strings.Trim(l[a:b], "*") == "" {
				kind = Wildcard
			}
			if b > a {
				ln.Parts = append(ln.Parts, part(l, a, b, kind))
			}
		})
	}
	// tell puts what is wrong on the first line that it is about.
	tell := func(from, to int, what string, warns bool) {
		first := true
		lines(from, to, func(ln *Line, l string, a, b int) {
			if !first || ln.Error != "" || warns && ln.Warning != "" {
				first = false
				return
			}
			first = false
			if ln.Mark == nil || !warns {
				if a == b { // the end of a line, where something is missing
					a = len(strings.TrimRight(l[:a], " \t"))
					a -= lastRune(l[:a])
				}
				m := part(l, a, b, "")
				ln.Mark = &m
			}
			if warns {
				ln.Warning = what
				res.Warnings++
				return
			}
			ln.Error = what
			res.Errors++
			if ln.Warning != "" {
				ln.Warning = ""
				res.Warnings--
			}
		})
	}
	var set *hiss.Set
	var errs []error
	if place == hiss.Interception {
		var d *interception.Rules
		d, errs = interception.Compile(text, nil)
		set = d.Set()
	} else {
		var d *ruleset.Rules
		d, errs = ruleset.CompileHiss(text, nil)
		set = d.Set()
	}
	for _, err := range errs {
		from, to := 0, len(raw[0])
		var e *hiss.Error
		if errors.As(err, &e) {
			from, to = min(e.Pos, len(text)), min(e.End, len(text))
		}
		tell(from, max(from, to), err.Error(), false)
	}
	for _, r := range set.Rules {
		one := &hiss.Set{Rules: []*hiss.Rule{r}}
		if err := config.CheckHissApps(one); err != nil {
			tell(r.Pos, r.End, trimRule(err.Error()), false)
			continue
		}
		if run := r.Does("run"); run != nil && run.Arg("extension") != nil && !o.knows(run.Arg("extension").Text) {
			tell(r.Pos, r.End, noExtension(run.Arg("extension").Text), true)
		}
		one.Walk(func(n *hiss.Node) {
			if n.Op != hiss.OpFact {
				return
			}
			name := ""
			for _, a := range n.Args {
				if a.Name == "name" && a.Value.Op == hiss.OpText {
					name = a.Value.Value().Text
				}
			}
			switch {
			case n.Text == "extension" && !o.knows(name):
				tell(r.Pos, r.End, noExtension(name), true)
			case n.Text == "network" && o.Networks != nil && !slices.Contains(o.Networks, name):
				tell(r.Pos, r.End, fmt.Sprintf("there is no saved router %q, so the device is never on its network", name), true)
			case n.Text == "app" && o.NoApps:
				tell(r.Pos, r.End, "this device cannot tell which app connects: app(...) is never true here", true)
			}
		})
	}
	if o.Cursor >= 0 {
		res.Completion = hiss.Complete(text, bytesAt(text, o.Cursor), place,
			hiss.Known{Sites: o.Recent.Names, Extensions: o.Extensions, Networks: o.Networks, Devices: o.Devices})
	}
	return res
}

func lastRune(s string) int {
	_, n := utf8.DecodeLastRuneInString(s)
	return n
}

// bytesAt is where the UTF-16 offset n is in s.
func bytesAt(s string, n int) int {
	for i, r := range s {
		if n <= 0 {
			return i
		}
		n--
		if r >= 0x10000 {
			n--
		}
	}
	return len(s)
}

// Format gives rules in Hiss the usual form, without changing what they say.
// Others stay as they are.
func Format(text string) string {
	if !config.IsHiss(strings.Split(text, "\n")) {
		return text
	}
	return hiss.Format(text)
}

// Converted are rules of version 1 in version 2.
type Converted struct {
	// Apps are the policy's apps after it.
	Apps  []string        `json:"apps"`
	Text  string          `json:"text"`
	Notes []ConvertedNote `json:"notes"`
	// Lost is how many rules have no form in version 2: they are only comments in
	// Text. Never to be used without the person's yes.
	Lost int `json:"lost"`
}

// ConvertedNote is something to know about a rule: how it now differs.
type ConvertedNote struct {
	Rule string `json:"rule"` // as it was
	Text string `json:"text"`
	Lost bool   `json:"lost,omitempty"`
}

// Convert writes the rules of a policy in version 2: apps are those of its Apps
// box, allTraffic is its switch. With ModeIntercept text is that of its MITM tab.
func Convert(apps []string, text, mode string, allTraffic bool) (Converted, error) {
	out := Converted{Apps: apps, Notes: []ConvertedNote{}}
	if out.Apps == nil {
		out.Apps = []string{}
	}
	lines := strings.Split(text, "\n")
	if config.IsHiss(lines) {
		out.Text = text
		return out, nil
	}
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	var r convert.Result
	if mode == ModeIntercept {
		r = convert.Interception(lines, convert.Options{Session: ruleset.SessionTTL})
	} else {
		// The apps stay in their box, but for names (tag=) and apps that are only
		// named (route=false): the rules say that now.
		if slices.ContainsFunc(apps, func(a string) bool {
			p, err := config.ParseApp(a)
			return err == nil && (p.Tag != "" || p.Limited)
		}) {
			if allTraffic {
				return out, errors.New("this policy takes all traffic and has apps with options (app[...]): take one of them out, then convert it")
			}
			all := make([]string, 0, len(apps)+len(lines))
			for _, a := range apps {
				all = append(all, appLine(a))
			}
			lines, out.Apps = append(all, lines...), []string{}
		}
		r = convert.Policy(lines, convert.Options{Session: ruleset.SessionTTL})
	}
	out.Text = r.Text
	for _, n := range r.Notes {
		rule := ""
		if n.Line > 0 && n.Line <= len(lines) {
			rule = strings.TrimSpace(lines[n.Line-1])
		}
		if n.Lost {
			out.Lost++
		}
		out.Notes = append(out.Notes, ConvertedNote{Rule: rule, Text: n.Text, Lost: n.Lost})
	}
	return out, nil
}

// appLine is an app of a policy as a line of rules.
func appLine(a string) string {
	if a = strings.TrimSpace(a); strings.HasPrefix(a, "[") {
		return "app" + a
	}
	return "app:" + a
}
