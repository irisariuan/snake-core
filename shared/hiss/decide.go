package hiss

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
)

// Sure is what is known of a condition: a connection that has just begun has
// no method yet, and a request no status.
type Sure int8

const (
	No Sure = iota
	Maybe
	YesSure
)

// Case is what the rules are asked about.
type Case struct {
	// Trigger is what happened; "": what the place's rules mean without one.
	Trigger string
	// Names of the destination: the one asked for, then those it is an alias of.
	Names []string
	Addr  netip.Addr
	// Path of the request; "": not known yet.
	Path string
	// Ask tells a fact, ok false: not known yet. in has the arguments by name.
	Ask func(fact string, in map[string]*Node) (v Value, ok bool)
	// Var tells a variable that was set; ok false: it is as it was written.
	Var func(name string) (v Value, ok bool)
	// Network: the address belongs to AS13335.
	Network func(as string, a netip.Addr) bool
}

// Site is a pattern of an argument, as connected(example.com) has.
func (n *Node) Site(name string) bool { return n.m != nil && n.m.site.Match(name) }

// Value of an argument.
func (n *Node) Value() Value { return n.m.value }

// Text of an argument, with what "$name" stands for now. part tells the parts
// of the request (Place.Parts), made safe for where they go. ok false: not
// known yet.
func (s *Set) Text(n *Node, c *Case, part func(name string) (string, bool)) (out string, ok bool) {
	if !n.Fills {
		return n.Text, true
	}
	ok = true
	return insideRe.ReplaceAllStringFunc(n.Text, func(m string) string {
		if m == "$$" {
			return "$"
		}
		name := strings.Trim(m, "${}")
		v, isVar := s.Vars[name]
		if !isVar {
			t, known := part(name)
			ok = ok && known
			return t
		}
		if c.Var != nil {
			if now, set := c.Var(name); set {
				v = now
			}
		}
		return v.String()
	}), ok
}

// String is the value as it stands in a text.
func (v Value) String() string {
	switch v.Kind {
	case Text, Word:
		return v.Text
	case Bool:
		return strconv.FormatBool(v.Num != 0)
	case Time:
		return fmt.Sprintf("%02d:%02d", int(v.Num)/60, int(v.Num)%60)
	}
	return strconv.FormatFloat(v.Num, 'f', -1, 64)
}

func not(s Sure) Sure { return YesSure - s }

// is works a node out for one of the names. What not leaves out, it leaves out
// for all names of an answer: neg says that the node is under one.
func (s *Set) is(n *Node, c *Case, name string, neg bool) Sure {
	switch n.Op {
	case OpNot:
		return not(s.is(n.Kids[0], c, name, !neg))
	case OpAnd:
		out := YesSure
		for _, k := range n.Kids {
			if out = min(out, s.is(k, c, name, neg)); out == No {
				break
			}
		}
		return out
	case OpOr:
		out := No
		for _, k := range n.Kids {
			if out = max(out, s.is(k, c, name, neg)); out == YesSure {
				break
			}
		}
		return out
	case OpSite:
		ok := false
		switch {
		case n.m.named && neg:
			ok = slices.ContainsFunc(c.Names, s.names)
		case n.m.named:
			ok = name != "" && s.names(name)
		case neg:
			ok = slices.ContainsFunc(c.Names, n.m.site.Match)
		default:
			ok = name != "" && n.m.site.Match(name)
		}
		switch {
		case !ok:
			return No
		case n.m.path == nil:
			return YesSure
		case c.Path == "":
			return Maybe
		}
		return sure(n.m.path.MatchString(c.Path))
	case OpAddr:
		if !c.Addr.IsValid() {
			return Maybe
		}
		return sure(n.m.net.Contains(c.Addr.Unmap()))
	case OpNet:
		if !c.Addr.IsValid() || c.Network == nil {
			return Maybe
		}
		return sure(c.Network(n.Text, c.Addr.Unmap()))
	case OpFact, OpRef:
		v, ok := s.fact(n, c)
		if !ok {
			return Maybe
		}
		return sure(v.Kind != Bool || v.Num != 0) // param("id"): it is there
	case OpCompare:
		v, ok := s.fact(n.Kids[0], c)
		if !ok {
			return Maybe
		}
		return sure(compare(v, n.Text, n.m.value))
	}
	return No
}

// names: a rule of the policy names the site. That is what * stands for,
// wherever it is: neither "*" and "**" nor what "!" and "not" leave out are names.
func (s *Set) names(site string) bool {
	return s.name(site) || slices.ContainsFunc(s.Also, func(o *Set) bool { return o.name(site) })
}

func (s *Set) name(site string) bool {
	s.once.Do(func() {
		var list []*Rule
		var walk func(n *Node)
		walk = func(n *Node) {
			switch {
			case n.Op == OpSite && !n.m.named && strings.Trim(n.m.site.Value, "*.") != "":
				list = append(list, &Rule{Target: &Node{Op: OpSite, m: &matcher{site: n.m.site}}})
			case n.Op == OpAnd || n.Op == OpOr:
				for _, k := range n.Kids {
					walk(k)
				}
			}
		}
		for _, r := range s.Rules {
			if !r.Out {
				walk(r.Target)
			}
		}
		s.sites = newIndex(list)
		s.named = list
	})
	for _, i := range s.sites.near([]string{site}) {
		if s.named[i].Target.m.site.Match(site) {
			return true
		}
	}
	return false
}

func sure(b bool) Sure {
	if b {
		return YesSure
	}
	return No
}

func (s *Set) fact(n *Node, c *Case) (Value, bool) {
	if n.Op == OpRef {
		if c.Var != nil {
			if v, ok := c.Var(n.Text); ok {
				return v, true
			}
		}
		return s.Vars[n.Text], true
	}
	if c.Ask == nil {
		return Value{}, false
	}
	return c.Ask(n.Text, named(n.Args))
}

func named(args []Arg) map[string]*Node {
	if len(args) == 0 {
		return nil
	}
	m := make(map[string]*Node, len(args))
	for _, a := range args {
		m[a.Name] = a.Value
	}
	return m
}

func compare(v Value, op string, w Value) bool {
	if v.List != nil { // several headers with this name: one of them is enough
		return slices.ContainsFunc(v.List, func(x Value) bool { return compare(x, op, w) })
	}
	same := func(w Value) bool {
		if v.Kind == Text || v.Kind == Word {
			return v.Text == w.Text
		}
		return v.Num == w.Num
	}
	switch op {
	case "==":
		return v.Kind != "" && same(w)
	case "!=":
		return !same(w)
	case "contains":
		return strings.Contains(strings.ToLower(v.Text), strings.ToLower(w.Text))
	case "matches":
		return v.Kind != "" && w.re.MatchString(v.Text)
	case "in":
		if w.Range {
			if w.Num > w.To { // 22:00..07:00
				return v.Num >= w.Num || v.Num <= w.To
			}
			return v.Num >= w.Num && v.Num <= w.To
		}
		return slices.ContainsFunc(w.List, same)
	case "<":
		return v.Num < w.Num
	case "<=":
		return v.Num <= w.Num
	case ">":
		return v.Num > w.Num
	case ">=":
		return v.Num >= w.Num
	}
	return false
}

func (s *Set) fits(r *Rule, c *Case) Sure {
	out := No
	for _, n := range c.Names {
		if out = max(out, s.is(r.Target, c, n, false)); out == YesSure {
			return out
		}
	}
	if len(c.Names) == 0 {
		return s.is(r.Target, c, "", false)
	}
	return out
}

// Decision is what the rules say.
type Decision struct {
	Left *Rule   // this line leaves it out: nothing else counts
	One  *Rule   // the rule that decides, of the actions that exclude each other
	All  []*Rule // those that are all done, from top to bottom
	// Open are rules that could still fit once more is known. While one has a
	// lower rank than One, One is not certain.
	Open []*Rule
}

// Sure: nothing that is still open can change what One says. Until then a
// place waits or stops the traffic; it never goes on as if the answer were no.
func (d *Decision) Sure() bool {
	return !slices.ContainsFunc(d.Open, func(r *Rule) bool { return r.Out || d.One == nil || r.rank < d.One.rank })
}

// Decide asks the rules.
func (s *Set) Decide(c *Case) (d Decision) {
	what := c.Trigger
	if what == "" {
		what = s.place.Triggers[0].Name
	}
	for _, i := range s.index.near(c.Names) {
		r := s.Rules[i]
		if r.Trigger != what && !(r.Out && r.Trigger == s.place.Triggers[0].Name) { // ! counts for all of them
			continue
		}
		switch s.fits(r, c) {
		case No:
		case Maybe:
			d.Open = append(d.Open, r)
		default:
			if r.Out {
				return Decision{Left: r}
			}
			// A line with several triggers is done once, however many fit.
			if k := len(d.All); r.all && (k == 0 || d.All[k-1].Pos != r.Pos) {
				d.All = append(d.All, r)
			}
			if r.rank < 1<<30 && (d.One == nil || r.rank < d.One.rank) {
				d.One = r
			}
		}
	}
	return d
}

// index finds the rules that a name can fit without asking all: most lines of
// a long list are plain names.
type index struct {
	whole, below map[string][]int32
	rest         []int32
}

func newIndex(rules []*Rule) index {
	x := index{whole: map[string][]int32{}, below: map[string][]int32{}}
	for i, r := range rules {
		keys, ok := anchors(r.Target)
		if !ok {
			x.rest = append(x.rest, int32(i))
			continue
		}
		for _, k := range keys {
			v := k.m.site.Value
			if k.m.site.Kind != match.Subdomains {
				x.whole[v] = append(x.whole[v], int32(i))
			}
			if k.m.site.Kind != match.Exact {
				x.below[v] = append(x.below[v], int32(i))
			}
		}
	}
	return x
}

// anchors are plain names of which one has to fit for the node to.
func anchors(n *Node) ([]*Node, bool) {
	switch n.Op {
	case OpSite:
		k := n.m.site.Kind
		return []*Node{n}, !n.m.named && (k == match.Suffix || k == match.Exact || k == match.Subdomains)
	case OpAnd:
		for _, k := range n.Kids {
			if a, ok := anchors(k); ok {
				return a, true
			}
		}
	case OpOr:
		var out []*Node
		for _, k := range n.Kids {
			a, ok := anchors(k)
			if !ok {
				return nil, false
			}
			out = append(out, a...)
		}
		return out, true
	}
	return nil, false
}

func (x *index) near(names []string) []int32 {
	out := slices.Clone(x.rest)
	n := len(out)
	for _, name := range names {
		out = append(out, x.whole[name]...)
		for rest := name; ; {
			i := strings.IndexByte(rest, '.')
			if i < 0 {
				break
			}
			rest = rest[i+1:]
			out = append(out, x.below[rest]...)
		}
	}
	if len(out) > n {
		slices.Sort(out)
		out = slices.Compact(out)
	}
	return out
}
