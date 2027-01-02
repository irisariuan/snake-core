package rules

import (
	"errors"
	"fmt"
	"maps"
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
	var on *Line // how far the units of this line are counted
	var seen, units int
	for _, s := range hiss.Spans(text, place) {
		kind, ok := hissKinds[s.Kind]
		if !ok {
			continue
		}
		lines(s.Start, s.End, func(ln *Line, l string, a, b int) {
			if kind == Domain && strings.Trim(l[a:b], "*") == "" {
				kind = Wildcard
			}
			if b <= a {
				return
			}
			if on != ln {
				on, seen, units = ln, 0, 0
			}
			from := units + u16(l[seen:a])
			seen, units = b, from+u16(l[a:b])
			ln.Parts = append(ln.Parts, Part{Start: from, Len: units - from, Kind: kind})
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
	sets := []*hiss.Set{}
	if place == hiss.Interception {
		var d *interception.Rules
		d, errs = interception.CompileWith([]string{text}, nil, o.Names)
		set = d.Set()
	} else {
		var d *ruleset.Rules
		d, errs = config.CompileText(text, o.Names)
		set = d.Set()
	}
	if len(errs) == 0 && place == hiss.Interception {
		if err := config.Elsewhere(text); err != nil {
			errs = []error{err}
		}
	}
	sets = append(sets, set)
	if place == hiss.Connections && config.IsNewer(text) { // it has the MITM rules too
		d, more := interception.CompileWith([]string{text}, nil, o.Names)
		told := map[string]bool{}
		for _, err := range errs {
			told[errAt(err)] = true
		}
		for _, err := range more {
			if !told[errAt(err)] {
				errs = append(errs, err)
			}
		}
		for _, r := range d.Set().Rules {
			if !r.Out {
				res.MITM++
			}
		}
		sets = append(sets, d.Set())
	}
	var onSave []error
	var rules []*hiss.Rule
	for i, s := range sets {
		rules = append(rules, s.Rules...)
		if i == 0 || len(onSave) == 0 { // both tell of the same use lines
			onSave = append(onSave, s.OnSave...)
		}
	}
	// What is wrong with names of extensions keeps no rule from being used when it comes
	// from elsewhere, so only the editor says so.
	for _, err := range slices.Concat(errs, onSave) {
		from, to := 0, len(raw[0])
		var e *hiss.Error
		if errors.As(err, &e) {
			from, to = min(e.Pos, len(text)), min(e.End, len(text))
		}
		tell(from, max(from, to), err.Error(), false)
	}
	for _, r := range rules {
		one := &hiss.Set{Rules: []*hiss.Rule{r}}
		if err := config.CheckHissApps(one); err != nil {
			tell(r.Pos, r.End, trimRule(err.Error()), false)
			continue
		}
		if run := r.Does("run"); run != nil && run.Arg("extension") != nil && !o.knows(run.Arg("extension").Text) {
			tell(r.Pos, r.End, noExtension(run.Arg("extension").Text), true)
		}
		for _, name := range ruleset.Turns(one) {
			if n := o.Policies[name]; o.Policies != nil && n == 0 {
				tell(r.Pos, r.End, fmt.Sprintf("there is no policy %q, so nothing is turned on or off", name), true)
			} else if n > 1 {
				tell(r.Pos, r.End, fmt.Sprintf("several policies are called %q, so none of them is turned on or off", name), true)
			}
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
	if place == hiss.Connections && o.Lists != nil {
		for _, u := range hiss.ListUses(text) {
			if !slices.Contains(o.Lists, u.Name) {
				tell(u.Pos, u.End, fmt.Sprintf("there is no rule list %q", u.Name), false)
			}
		}
	}
	for _, s := range sets {
		for _, n := range s.Notes(text) {
			tell(min(n.Pos, len(text)), min(n.End, len(text)), n.Text, true)
		}
	}
	if o.Cursor >= 0 {
		res.Completion = hiss.Complete(text, bytesAt(text, o.Cursor), place,
			hiss.Known{Sites: o.Recent.Names, Extensions: o.Extensions, Declares: o.Names, Networks: o.Networks, Policies: slices.Sorted(maps.Keys(o.Policies)), Devices: o.Devices, Lists: o.Lists})
	}
	return res
}

// errAt is an error with its place.
func errAt(err error) string {
	var e *hiss.Error
	if errors.As(err, &e) {
		return fmt.Sprint(e.Pos, e.End, err)
	}
	return err.Error()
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

// Upgraded are the rules of a policy and its MITM tab, both in version 2, as one text in
// version 2.1.
type Upgraded struct {
	Text  string          `json:"text"`
	Notes []ConvertedNote `json:"notes"`
	// Lost is how many rules do not mean the same any more. Never to be used without the
	// person's yes.
	Lost int `json:"lost"`
}

// Upgrade writes rules in version 2 in version 2.1 with the same meaning.
func Upgrade(policy, tab string) (Upgraded, error) {
	for _, text := range []string{policy, tab} {
		if strings.TrimSpace(text) != "" && (!config.IsHiss(strings.Split(text, "\n")) || config.IsNewer(text)) {
			return Upgraded{}, errors.New("these rules are not in version 2")
		}
	}
	r := hiss.Upgrade(policy, tab)
	out := Upgraded{Text: r.Text, Notes: make([]ConvertedNote, 0, len(r.Notes))}
	for _, n := range r.Notes {
		if n.Lost {
			out.Lost++
		}
		out.Notes = append(out.Notes, ConvertedNote{Rule: n.Rule, Text: n.Text, Lost: n.Lost})
	}
	return out, nil
}

// ToConvert is what Convert writes in version 2.
type ToConvert struct {
	Apps []string `json:"apps"` // of the policy
	Text string   `json:"text"` // its rules or, with ModeIntercept, its MITM tab
	Mode string   `json:"mode"`
	// AllTraffic is the policy's switch, and Lists says that it uses rule lists.
	AllTraffic bool `json:"all_traffic"`
	Lists      bool `json:"lists"`
}

// Convert writes the rules of a policy in version 2.
func Convert(q ToConvert) (Converted, error) { return toHiss(q, false) }

// toHiss is Convert. boxed: what the box of apps says goes into the text later (ToNewest),
// so the apps stay there unless a rule names one.
func toHiss(q ToConvert, boxed bool) (Converted, error) {
	apps, text, mode := q.Apps, q.Text, q.Mode
	out := Converted{Apps: apps, Notes: []ConvertedNote{}}
	if mode == ModeApps {
		return out, errors.New("the apps of a policy are the same in both versions")
	}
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
		// The apps stay in their box, where they are for all rules. They go into
		// the rules when some have a name (tag=) or are only named (route=false),
		// or when a rule is for an app of its own.
		named := slices.ContainsFunc(lines, func(l string) bool {
			l = strings.TrimSpace(l)
			return config.IsAppSite(l) || isAppLine(l, ModeAny)
		})
		moves := named || !boxed && slices.ContainsFunc(apps, func(a string) bool {
			p, err := config.ParseApp(a)
			return err == nil && (p.Tag != "" || p.Limited)
		})
		inside := len(apps) > 0 || slices.ContainsFunc(lines, func(l string) bool { return isAppLine(strings.TrimSpace(l), ModeAny) })
		if moves && inside {
			// What is not in the rules would then count for every app.
			if q.AllTraffic {
				return out, errors.New("this policy takes all traffic of some apps, and some of its rules are for single apps: version 2 cannot say both yet")
			}
			if q.Lists {
				return out, errors.New("this policy has apps, rules for single apps and rule lists. In version 2 its lists would count for every app: take the lists out, then convert it")
			}
		}
		if moves {
			out.Notes = append(out.Notes, ConvertedNote{Text: "the rules name the apps now: a rule that blocks for one app also blocks when it is not known which app connects, and leak protection is for the apps that the rules name"})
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

// appLine is an app of a policy as a line of rules. A name and a path say so there, as
// [tag=x]:curl.exe would be a site for the app x.
func appLine(a string) string {
	a = strings.TrimSpace(a)
	opts := ""
	if n := config.OptionsEnd(a); n > 0 {
		opts, a = a[:n-1], strings.TrimSpace(a[n:])
	}
	if r, err := config.ParseApp(a); err == nil && !r.Children {
		word := map[string]string{config.AppName: "name:", config.AppPath: "path:"}[r.Kind]
		if !strings.HasPrefix(strings.ToLower(a), word) {
			a = word + a
		}
	}
	return "app" + opts + ":" + a
}
