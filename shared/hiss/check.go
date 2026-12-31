package hiss

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
)

// Kind of a value.
type Kind string

const (
	Bool   Kind = "yes or no"
	Number Kind = "number"
	Text   Kind = "text"
	Time   Kind = "time of day"
	Long   Kind = "length of time" // 10m
	Speed  Kind = "speed"          // 50KB
	Word   Kind = "word"           // one of Param.Words
	Site   Kind = "site"
	Target Kind = "site or address"
	Var    Kind = "variable"
	Any    Kind = "value"
)

// Param is what a fact or an action takes in its parentheses.
type Param struct {
	Name  string
	Kind  Kind
	Words []string
	// Must: it cannot be left out. Named: only as NAME: VALUE.
	Must, Named bool
}

// Fact is something that a rule can ask for.
type Fact struct {
	Name   string
	Kind   Kind
	Words  []string // of a Word; nil: any
	Params []Param
}

// Action is something that a rule can do.
type Action struct {
	Name   string
	Params []Param
	// Rank: of the rules that fit, that with the lowest rank decides, and of
	// several the first. All: every one that fits is done, from top to bottom.
	Rank int
	All  bool
}

// Trigger is what starts a rule. The first of a place goes without saying:
// example.com -> drop is on connect(example.com) -> drop.
type Trigger struct {
	Name string
	// Of is what it takes in its parentheses: Target, Site, or Text for the
	// value of the fact Fact.
	Of   Kind
	Fact string
	// Actions that make sense then; nil: all. Lasting: they need for:, as
	// there is no connection yet that they could be about.
	Actions []string
	Lasting []string
}

// Place is where rules stand, with what there is to ask for and to do.
type Place struct {
	Name string
	// Parts of the request that "..." can have in it, as $path.
	Parts   []string
	Default string // the action of a line that has none
	// Triggers: the first is meant when a line names none.
	Triggers []Trigger
	Facts    []Fact
	Actions  []Action
}

// Limits of what a text can grow to.
const (
	maxDepth = 16
	maxNodes = 1 << 20
	maxText  = 1 << 20
)

// matcher is what a node was compiled to.
type matcher struct {
	site  match.Pattern
	path  *regexp.Regexp
	named bool // it is *: the sites that the policy names
	net   netip.Prefix
	re    *regexp.Regexp
	value Value
	fact  *Fact
}

// Rule is a rule ready for use.
type Rule struct {
	Trigger string
	Target  *Node
	Out     bool
	Do      []*Do
	// Pos and End are where it stands in the text.
	Pos, End int
	rank     int
	all      bool
}

// Set are the rules of a text.
type Set struct {
	Rules []*Rule
	Vars  map[string]Value
	place *Place
	index index
	// Also are the policy's other rules, those of its other places: * has the
	// sites that they name too. Set it before the first Decide.
	Also  []*Set
	once  sync.Once
	sites index
	named []*Rule
}

type scope struct {
	up   *scope
	vals map[string]*Node
}

func (s *scope) get(name string) (*Node, *scope, bool) {
	for ; s != nil; s = s.up {
		if n, ok := s.vals[name]; ok {
			return n, s, true
		}
	}
	return nil, nil, false
}

type checker struct {
	place  *Place
	consts *scope
	fns    map[string]*stmt
	set    *Set
	errs   []error
	nodes  int
	src    string
	seen   map[string]*Rule
	late   bool // the arguments of an action: a text can wait for the request
}

// Compile reads a text. Lines with mistakes are left out and told of.
func Compile(src string, place *Place) (*Set, []error) {
	stmts, errs := parse(src)
	c := &checker{place: place, consts: &scope{vals: map[string]*Node{}}, fns: map[string]*stmt{}, errs: errs, src: src, seen: map[string]*Rule{},
		set: &Set{place: place, Vars: map[string]Value{}}}
	// Names first: a rule can stand above what it uses.
	c.names(stmts, true)
	c.defined(stmts)
	c.rules(stmts, nil)
	c.set.index = newIndex(c.set.Rules)
	return c.set, c.errs
}

func (c *checker) fail(err error) { c.errs = append(c.errs, err) }

func (c *checker) known(name string) bool {
	_, v := c.set.Vars[name]
	_, _, k := c.consts.get(name)
	return v || k || c.fns[name] != nil
}

func (c *checker) names(list []*stmt, outside bool) {
	for _, st := range list {
		if st.what == "if" {
			c.names(st.body, false)
			c.names(st.other, false)
		}
		if st.what == "if" || st.what == "rule" {
			continue
		}
		at := token{pos: st.pos, end: st.end}
		switch {
		case !outside:
			c.fail(errAt(at, "%s stands outside of { }: it counts for the whole text", st.what))
		case c.known(st.name):
			c.fail(errAt(at, "there is already something called %s", st.name))
		case c.fact(st.name) != nil || c.action(st.name) != nil || st.name == "site" || slices.Contains(parts, st.name):
			c.fail(errAt(at, "%s means something already: choose another name", st.name))
		case slices.ContainsFunc(st.params, func(p param) bool { return slices.Contains(parts, p.name) }):
			c.fail(errAt(at, "%s are parts of the request: choose another name", strings.Join(parts, ", ")))
		case st.what == "const":
			c.consts.vals[st.name] = st.target
		case st.what == "fn":
			c.fns[st.name] = st
		default:
			v, err := c.value(st.target, nil)
			if err != nil {
				c.fail(err)
				continue
			}
			c.set.Vars[st.name] = v
		}
	}
}

// samples are values of the types a parameter can have: a function is checked
// with them where it is written, used or not.
var samples = map[string]*Node{
	"site":      {Op: OpSite, Text: "a.example"},
	"address":   {Op: OpAddr, Text: "192.0.2.1"},
	"condition": {Op: OpSite, Text: "a.example"},
	"text":      {Op: OpText, Text: "text"},
	"number":    {Op: OpWord, Text: "1"},
	"duration":  {Op: OpWord, Text: "1m"},
	"speed":     {Op: OpWord, Text: "1KB"},
	"time":      {Op: OpWord, Text: "12:00"},
	"boolean":   {Op: OpFact, Text: "true"},
}

const typeNames = "site, address, condition, text, number, duration, speed, time, boolean"

var valueKinds = map[string]Kind{"text": Text, "number": Number, "duration": Long, "speed": Speed, "time": Time, "boolean": Bool}

// typed checks an argument of a function.
func (c *checker) typed(n *Node, p param) error {
	ok := false
	switch p.typ {
	case "site":
		ok = n.Op == OpSite
	case "address":
		ok = n.Op == OpAddr
	case "condition":
		ok = n.m != nil && n.Op != OpText && n.Op != OpWord
	default:
		if n.Fills {
			ok = p.typ == "text"
			break
		}
		v, err := c.value(n, nil)
		ok = err == nil && v.Kind == valueKinds[p.typ] && v.List == nil && !v.Range && v.re == nil
	}
	if !ok {
		return errAt(n.tok, "%s: a %s goes here", p.name, p.typ)
	}
	return nil
}

// defined checks what const and fn stand for, used or not.
func (c *checker) defined(list []*stmt) {
	for _, st := range list {
		var err error
		switch {
		case st.what == "const" && c.consts.vals[st.name] == st.target:
			_, err = c.expandValue(st.target, c.consts, 0)
		case st.what == "fn" && c.fns[st.name] == st:
			var args []Arg
			for _, p := range st.params {
				n := *samples[p.typ]
				n.tok = p.tok
				args = append(args, Arg{p.name, &n})
				if p.def != nil {
					d, e := c.expandValue(p.def, c.consts, 0)
					if e == nil {
						e = c.typed(d, p)
					}
					if e != nil {
						err = e
					}
				}
			}
			if err == nil && st.do != nil {
				err = c.actions(&Rule{}, []*Do{{Name: st.name, Args: args, tok: token{pos: st.pos, end: st.end}}})
			} else if err == nil {
				_, err = c.expand(&Node{Op: OpFact, Text: st.name, Args: args}, c.consts, 0)
			}
		}
		if err != nil {
			c.fail(err)
		}
	}
}

func (c *checker) fact(name string) *Fact {
	if i := slices.IndexFunc(c.place.Facts, func(f Fact) bool { return f.Name == name }); i >= 0 {
		return &c.place.Facts[i]
	}
	return nil
}

func (c *checker) action(name string) *Action {
	if i := slices.IndexFunc(c.place.Actions, func(a Action) bool { return a.Name == name }); i >= 0 {
		return &c.place.Actions[i]
	}
	return nil
}

func (c *checker) rules(list []*stmt, cond *Node) {
	for _, st := range list {
		switch st.what {
		case "if":
			n, err := c.expand(st.target, c.consts, 0)
			if err != nil {
				c.fail(err)
				continue // neither branch: which one it would be is not known
			}
			c.rules(st.body, both(cond, n))
			c.rules(st.other, both(cond, &Node{Op: OpNot, Kids: []*Node{n}, tok: n.tok}))
		case "rule":
			var made []*Rule
			for _, q := range st.parts {
				r, err := c.rule(st, q, cond)
				if err != nil {
					c.fail(err)
					made = nil
					break
				}
				made = append(made, r)
			}
			for _, r := range made {
				c.same(r)
			}
			c.set.Rules = append(c.set.Rules, made...)
		}
	}
}

// rule makes the rule for one of the triggers of a line.
func (c *checker) rule(st *stmt, q part, cond *Node) (*Rule, error) {
	r := &Rule{Out: st.out, Pos: st.pos, End: st.end, Trigger: c.place.Triggers[0].Name}
	n := &Node{Op: OpAnd, m: &matcher{}} // always
	var err error
	if q.cond != nil {
		if n, err = c.expand(q.cond, c.consts, 0); err != nil {
			return nil, err
		}
	}
	switch {
	case len(st.do) == 0 && !st.out && (q.on != nil || asks(n)):
		return nil, errAt(q.tok, "say what to do, as in ... -> %s", c.place.Default)
	case q.on != nil:
		if n, err = c.trigger(r, q.on, st.do, n); err != nil {
			return nil, err
		}
	}
	r.Target = both(cond, n)
	if err := c.actions(r, st.do); err != nil {
		return nil, err
	}
	if never(r.Target) {
		return nil, errAt(q.tok, "this can never be: no site fits all of it")
	}
	return r, nil
}

// same finds the line that says something else about the same target: one of
// the two never counts.
func (c *checker) same(r *Rule) {
	if r.Out || r.rank == 1<<30 {
		return
	}
	k := r.Trigger + " " + key(r.Target)
	if o := c.seen[k]; o == nil {
		c.seen[k] = r
	} else if c.text(o.Do) != c.text(r.Do) {
		c.fail(&Error{r.Pos, r.End, fmt.Sprintf("an earlier line says something else about the same: %s", c.src[o.Pos:o.End])})
	}
}

func (c *checker) text(do []*Do) string {
	var b strings.Builder
	for _, d := range do {
		b.WriteString(d.Name)
		for _, a := range d.Args {
			b.WriteString(";" + a.Name + "=" + key(a.Value))
		}
	}
	return b.String()
}

// key is the same for nodes that mean the same.
func key(n *Node) string {
	if len(n.Kids)+len(n.Args) == 0 && (n.m == nil || n.m.value.Kind == "") {
		return string(n.Op) + n.Text
	}
	var b strings.Builder
	b.WriteString(string(n.Op) + n.Text)
	if n.m != nil {
		fmt.Fprintf(&b, "%v%v%v", n.m.value.Kind, n.m.value.Text, n.m.value.Num)
	}
	b.WriteString("(")
	for _, k := range n.Kids {
		b.WriteString(key(k) + ",")
	}
	for _, a := range n.Args {
		b.WriteString(a.Name + ":" + key(a.Value) + ",")
	}
	return b.String() + ")"
}

// never finds contradictions that are plain to see: two names of which none is
// below the other, a thing and its opposite, a fact that is two things.
func never(n *Node) bool {
	switch n.Op {
	case OpOr:
		return !slices.ContainsFunc(n.Kids, func(k *Node) bool { return !never(k) })
	case OpAnd:
		all := flat(n)
		for i, a := range all {
			if never(a) {
				return true
			}
			for _, b := range all[:i] {
				if apart(a, b) || a.Op == OpNot && key(a.Kids[0]) == key(b) || b.Op == OpNot && key(b.Kids[0]) == key(a) {
					return true
				}
			}
		}
	}
	return false
}

func flat(n *Node) (out []*Node) {
	if n.Op != OpAnd {
		return []*Node{n}
	}
	for _, k := range n.Kids {
		out = append(out, flat(k)...)
	}
	return out
}

func apart(a, b *Node) bool {
	if a.Op == OpCompare && b.Op == OpCompare && a.Text == "==" && b.Text == "==" && a.Kids[0].Text != "request_header" && a.Kids[0].Text != "response_header" && a.Kids[0].Text != "param" {
		return key(a.Kids[0]) == key(b.Kids[0]) && (a.m.value.Text != b.m.value.Text || a.m.value.Num != b.m.value.Num)
	}
	x, ok := anchors(a)
	y, ok2 := anchors(b)
	if !ok || !ok2 || a.Op != OpSite || b.Op != OpSite {
		return false
	}
	p, q := x[0].m.site.Value, y[0].m.site.Value
	return p != q && !strings.HasSuffix(p, "."+q) && !strings.HasSuffix(q, "."+p)
}

// trigger adds what starts the rule to its condition n.
func (c *checker) trigger(r *Rule, on *trigger, do []*Do, n *Node) (*Node, error) {
	i := slices.IndexFunc(c.place.Triggers, func(t Trigger) bool { return t.Name == on.name })
	if i < 0 {
		return nil, errAt(on.tok, "nothing here starts with %q (%s)", on.name, join(c.place.Triggers, func(t Trigger) string { return t.Name }))
	}
	t := c.place.Triggers[i]
	r.Trigger = t.Name
	for _, d := range c.done(do) {
		if t.Actions != nil && !slices.Contains(t.Actions, d.Name) && c.action(d.Name) != nil {
			return nil, errAt(d.tok, "on %s there is nothing to %s (%s)", t.Name, d.Name, strings.Join(t.Actions, ", "))
		}
		if slices.Contains(t.Lasting, d.Name) && !slices.ContainsFunc(d.Args, func(a Arg) bool { return a.Name == "for" }) {
			return nil, errAt(d.tok, "on %s there is no connection yet: say how long, as in %s(for: 10m)", t.Name, d.Name)
		}
	}
	if on.of == nil {
		return n, nil
	}
	if t.Of == Text {
		of, err := c.expand(&Node{Op: OpFact, Text: t.Fact, Args: []Arg{{"", on.of}}, tok: on.of.tok}, c.consts, 0)
		if err != nil {
			return nil, err
		}
		return both(of, n), nil
	}
	of, err := c.expand(on.of, c.consts, 0)
	if err != nil {
		return nil, err
	}
	if !only(of, t.Of == Target) {
		return nil, errAt(on.of.tok, "in the parentheses of %s go only sites: conditions go behind it with and", t.Name)
	}
	return both(of, n), nil
}

// done are the actions with those in functions.
func (c *checker) done(do []*Do) (out []*Do) {
	for _, d := range do {
		if fn := c.fns[d.Name]; fn != nil {
			out = append(out, fn.do...)
			continue
		}
		out = append(out, d)
	}
	return out
}

// only: there are only sites in it, or addresses too.
func only(n *Node, addrs bool) bool {
	switch n.Op {
	case OpAnd, OpOr, OpNot:
		return !slices.ContainsFunc(n.Kids, func(k *Node) bool { return !only(k, addrs) })
	case OpAddr, OpNet:
		return addrs
	}
	return n.Op == OpSite
}

// asks: there is no site, address or app in it, only a question: method == POST
// alone on a line is rather a line that is not finished.
func asks(n *Node) bool {
	switch n.Op {
	case OpCompare:
		return true
	case OpNot:
		return true
	case OpAnd, OpOr:
		return !slices.ContainsFunc(n.Kids, func(k *Node) bool { return !asks(k) })
	}
	return false
}

func both(a, b *Node) *Node {
	if a == nil {
		return b
	}
	if b.Op == OpAnd && len(b.Kids) == 0 { // always
		return a
	}
	return &Node{Op: OpAnd, Kids: []*Node{a, b}, tok: b.tok}
}

func (c *checker) actions(r *Rule, do []*Do) error {
	if r.Out {
		return nil
	}
	if len(do) == 0 {
		do = []*Do{{Name: c.place.Default}}
	}
	var all []*Do
	for _, d := range do {
		if fn := c.fns[d.Name]; fn != nil {
			if fn.do == nil {
				return errAt(d.tok, "%s stands for sites, not for something to do", d.Name)
			}
			in, err := c.bind(fn, d.Args, c.consts, d.tok, 0)
			if err != nil {
				return err
			}
			for _, x := range fn.do {
				y := &Do{Name: x.Name, tok: d.tok}
				for _, a := range x.Args {
					v, err := c.expandValue(a.Value, in, 0)
					if err != nil {
						return err
					}
					y.Args = append(y.Args, Arg{a.Name, v})
				}
				all = append(all, y)
			}
			continue
		}
		all = append(all, d)
	}
	r.rank = 1 << 30
	for _, d := range all {
		a := c.action(d.Name)
		if a == nil {
			return errAt(d.tok, "%q is nothing that can be done here (%s)", d.Name, join(c.place.Actions, func(a Action) string { return a.Name }))
		}
		c.late = true
		args, err := c.args(d.Name, a.Params, d.Args, d.tok)
		c.late = false
		if err != nil {
			return err
		}
		if d.Name == "set" {
			if v, k := c.set.Vars[args[0].Value.Text], c.kind(args[1].Value); v.Kind != k {
				return errAt(args[1].Value.tok, "$%s is a %s and stays one: this is a %s", args[0].Value.Text, v.Kind, k)
			}
		}
		if other := slices.IndexFunc(r.Do, func(o *Do) bool { return !c.action(o.Name).All }); !a.All && other >= 0 {
			return errAt(d.tok, "%s and %s cannot both be done", r.Do[other].Name, d.Name)
		}
		r.Do = append(r.Do, &Do{Name: d.Name, Args: args, tok: d.tok})
		r.all = r.all || a.All
		if !a.All {
			r.rank = min(r.rank, a.Rank)
		}
	}
	return nil
}

// kind is that of an argument, worked out now or when the rule is used.
func (c *checker) kind(n *Node) Kind {
	if n.Op == OpRef || n.Op == OpFact && n.m.fact == nil || n.Op == OpText || n.Op == OpWord {
		return n.m.value.Kind
	}
	if n.Op == OpFact {
		return n.m.fact.Kind
	}
	return Bool
}

func join[T any](list []T, name func(T) string) string {
	var out []string
	for _, x := range list {
		out = append(out, name(x))
	}
	return strings.Join(out, ", ")
}

// args puts the arguments in the order of the parameters and checks them.
func (c *checker) args(name string, params []Param, args []Arg, t token) ([]Arg, error) {
	out := make([]Arg, 0, len(params))
	seen, at := map[string]bool{}, 0
	for _, a := range args {
		var q *Param
		if a.Name == "" {
			for at < len(params) && (params[at].Named || seen[params[at].Name]) {
				at++
			}
			if at == len(params) {
				return nil, errAt(a.Value.tok, "%s takes no more than that (%s)", name, join(params, func(p Param) string { return p.Name }))
			}
			q = &params[at]
		} else if i := slices.IndexFunc(params, func(p Param) bool { return p.Name == a.Name }); i >= 0 {
			q = &params[i]
		} else {
			return nil, errAt(a.Value.tok, "%s has no %s: (%s)", name, a.Name, join(params, func(p Param) string { return p.Name }))
		}
		if seen[q.Name] {
			return nil, errAt(a.Value.tok, "%s: stands there twice", q.Name)
		}
		seen[q.Name] = true
		n := a.Value
		var err error
		if q.Kind != Var && n.m == nil {
			if n, err = c.expandValue(n, c.consts, 0); err != nil {
				return nil, err
			}
		}
		if n, err = c.fits(n, *q); err != nil {
			return nil, err
		}
		out = append(out, Arg{q.Name, n})
	}
	for _, q := range params {
		if q.Must && !seen[q.Name] {
			return nil, errAt(t, "%s needs %s", name, q.Name)
		}
	}
	return out, nil
}

func (c *checker) fits(n *Node, q Param) (*Node, error) {
	bad := func() error { return errAt(n.tok, "%s: a %s goes here", q.Name, q.Kind) }
	switch q.Kind {
	case Var:
		if n.Op != OpRef {
			return nil, bad()
		}
		if _, ok := c.set.Vars[n.Text]; !ok {
			return nil, errAt(n.tok, "there is no var %s", n.Text)
		}
		return n, nil
	case Site, Target:
		if n.Op != OpSite && !(q.Kind == Target && n.Op == OpAddr) {
			return nil, bad()
		}
		return n, nil
	}
	if n.m != nil && (n.Op == OpNot || n.Op == OpFact || n.Op == OpRef) { // worked out when the rule is used
		if q.Kind == Bool || q.Kind == Any {
			return n, nil
		}
		return nil, bad()
	}
	if n.Fills && c.late && (q.Kind == Text || q.Kind == Any) {
		return &Node{Op: OpText, Text: n.Text, Fills: true, late: true, tok: n.tok, m: &matcher{value: Value{Kind: Text}}}, nil
	}
	v, err := c.value(n, q.Words)
	if err != nil {
		return nil, err
	}
	if q.Kind != Any && v.Kind != q.Kind && !(q.Kind == Text && v.re != nil) {
		return nil, bad()
	}
	return &Node{Op: n.Op, Text: n.Text, tok: n.tok, m: &matcher{value: v}}, nil
}

// bind makes the names of a function's parameters.
func (c *checker) bind(fn *stmt, args []Arg, from *scope, t token, depth int) (*scope, error) {
	in := &scope{up: c.consts, vals: map[string]*Node{}}
	at := 0
	for _, a := range args {
		name := a.Name
		if name == "" {
			if at == len(fn.params) {
				return nil, errAt(a.Value.tok, "%s takes no more than %d", fn.name, len(fn.params))
			}
			name = fn.params[at].name
			at++
		} else if !slices.ContainsFunc(fn.params, func(p param) bool { return p.name == name }) {
			return nil, errAt(a.Value.tok, "%s has no %s:", fn.name, name)
		}
		if in.vals[name] != nil {
			return nil, errAt(a.Value.tok, "%s: stands there twice", name)
		}
		v, err := c.expandValue(a.Value, from, depth+1)
		if err != nil {
			return nil, err
		}
		if err := c.typed(v, fn.params[slices.IndexFunc(fn.params, func(p param) bool { return p.name == name })]); err != nil {
			return nil, err
		}
		in.vals[name] = v
	}
	for _, p := range fn.params {
		if in.vals[p.name] == nil {
			if p.def == nil {
				return nil, errAt(t, "%s needs %s", fn.name, p.name)
			}
			in.vals[p.name] = p.def
		}
	}
	return in, nil
}

var insideRe = regexp.MustCompile(`\$\$|\$(?:\{([a-z][a-z0-9_]*)\}|([a-z][a-z0-9_]*))`)

// inside puts the values in place of $name in a site.
func (c *checker) inside(text string, in *scope, t token, depth int) (string, error) {
	var err error
	out := insideRe.ReplaceAllStringFunc(text, func(m string) string {
		if err != nil || m == "$$" {
			return m
		}
		n, e := c.named(strings.Trim(m, "${}"), in, t, depth)
		if err = e; err == nil && n == nil {
			err = errAt(t, "$%s changes while Snake runs: it cannot stand inside a name", strings.Trim(m, "${}"))
		}
		if err != nil {
			return ""
		}
		return n.Text
	})
	return out, err
}

// text does so for a text in "...". What is only known when the rule is used
// stays: a var, or a part of the request.
func (c *checker) filled(n *Node, in *scope, depth int) (*Node, error) {
	var err error
	late, size := false, 0
	out := insideRe.ReplaceAllStringFunc(n.Text, func(m string) string {
		if err != nil || m == "$$" {
			return m
		}
		v, e := c.named(strings.Trim(m, "${}"), in, n.tok, depth)
		switch {
		case e != nil:
			err = e
			return ""
		case v == nil:
			late = true
			return "${" + strings.Trim(m, "${}") + "}"
		}
		s := v.Text
		if late = late || v.Fills; !v.Fills {
			s = strings.ReplaceAll(s, "$", "$$")
		}
		if size += len(s); size > maxText {
			err = errAt(n.tok, "this text is too long once its names are filled in")
			return ""
		}
		return s
	})
	if err != nil {
		return nil, err
	}
	if !late {
		out = strings.ReplaceAll(out, "$$", "$")
	}
	return &Node{Op: OpText, Text: out, Fills: late, late: late, tok: n.tok}, nil
}

// named is the one name, word or text that $name stands for; nil: that is only
// known when the rule is used.
func (c *checker) named(name string, in *scope, t token, depth int) (*Node, error) {
	if c.nodes++; c.nodes > maxNodes {
		return nil, errAt(t, "the rules are too large once their names are filled in")
	}
	n, at, ok := in.get(name)
	if !ok {
		if _, isVar := c.set.Vars[name]; isVar || slices.Contains(c.place.Parts, name) {
			return nil, nil
		}
		return nil, errAt(t, `there is no $%s; for the sign itself write \$, or the text in '...'`, name)
	}
	if depth > maxDepth {
		return nil, errAt(t, "$%s stands for itself", name)
	}
	switch {
	case n.Op == OpText && n.Fills && !n.late:
		return c.filled(n, at, depth+1)
	case n.Op == OpRef:
		return c.named(n.Text, at, t, depth+1)
	case n.Op == OpText || n.Op == OpWord || n.Op == OpSite || n.Op == OpAddr || n.Op == OpFact && len(n.Args) == 0:
		return n, nil
	}
	return nil, errAt(t, "$%s cannot stand inside a text or a name: only one name, word or text can", name)
}

// expandValue is expand for an argument: a text or a word stays one.
func (c *checker) expandValue(n *Node, in *scope, depth int) (*Node, error) {
	switch {
	case n.Op == OpText && n.Fills && !n.late:
		return c.filled(n, in, depth)
	case n.Op == OpText || n.Op == OpWord || n.Op == OpRegex:
		return n, nil
	case n.Op == OpList:
		out := *n
		out.Kids = slices.Clone(n.Kids)
		for i, k := range n.Kids {
			if k.Op != OpText && k.Op != OpRef {
				continue
			}
			var err error
			if out.Kids[i], err = c.expandValue(k, in, depth); err != nil {
				return nil, err
			}
		}
		return &out, nil
	case n.Op == OpFact && len(n.Args) == 0 && c.fact(n.Text) == nil:
		return n, nil // a word
	case n.Op == OpRef:
		if v, at, ok := in.get(n.Text); ok {
			if depth > maxDepth {
				return nil, errAt(n.tok, "$%s stands for itself", n.Text)
			}
			return c.expandValue(v, at, depth+1)
		}
	}
	return c.expand(n, in, depth)
}

// expand puts what they stand for in place of names, and compiles the rest.
func (c *checker) expand(n *Node, in *scope, depth int) (*Node, error) {
	if depth > maxDepth {
		return nil, errAt(n.tok, "%s stands for itself, or goes too deep", n.Text)
	}
	if c.nodes++; c.nodes > maxNodes {
		return nil, errAt(n.tok, "the rules are too large once their names are filled in")
	}
	switch n.Op {
	case OpAnd, OpOr, OpNot:
		out := &Node{Op: n.Op, tok: n.tok, m: &matcher{}}
		for _, k := range n.Kids {
			k, err := c.expand(k, in, depth)
			if err != nil {
				return nil, err
			}
			out.Kids = append(out.Kids, k)
		}
		return out, nil
	case OpRef:
		if v, at, ok := in.get(n.Text); ok {
			return c.expand(v, at, depth+1)
		}
		if v, ok := c.set.Vars[n.Text]; ok {
			return &Node{Op: OpRef, Text: n.Text, tok: n.tok, m: &matcher{value: v}}, nil
		}
		return nil, errAt(n.tok, "there is no $%s", n.Text)
	case OpSite:
		text, err := c.inside(n.Text, in, n.tok, depth)
		if err != nil {
			return nil, err
		}
		return c.site(text, n.tok)
	case OpRegex:
		return c.site("/"+n.Text+"/", n.tok)
	case OpAddr:
		p, _ := isAddress(n.Text)
		return &Node{Op: OpAddr, Text: n.Text, tok: n.tok, m: &matcher{net: p}}, nil
	case OpNet:
		return &Node{Op: OpNet, Text: n.Text, tok: n.tok, m: &matcher{}}, nil
	case OpFact:
		return c.call(n, in, depth)
	case OpCompare:
		return c.compare(n, in, depth)
	}
	return nil, errAt(n.tok, "a site or a condition goes here, not a value")
}

func (c *checker) call(n *Node, in *scope, depth int) (*Node, error) {
	if fn := c.fns[n.Text]; fn != nil {
		if fn.do != nil {
			return nil, errAt(n.tok, "%s is something to do: it goes behind ->", n.Text)
		}
		s, err := c.bind(fn, n.Args, in, n.tok, depth)
		if err != nil {
			return nil, err
		}
		return c.expand(fn.target, s, depth+1)
	}
	if n.Text == "site" { // for a path with signs of the language in it
		if len(n.Args) == 1 && n.Args[0].Value.Op == OpText {
			v, err := c.expandValue(n.Args[0].Value, in, depth)
			if err != nil {
				return nil, err
			}
			if v.Fills || v.Text == "" {
				return nil, errAt(n.tok, "what site( ) names has to be known when saving")
			}
			return c.site(v.Text, n.tok)
		}
		return nil, errAt(n.tok, `site takes a text, as in site("example.com/a(b)")`)
	}
	f := c.fact(n.Text)
	if f == nil {
		if len(n.Args) == 0 {
			return nil, errAt(n.tok, "%q is no site and no fact: write %s.example, or =%s for a device with that name", n.Text, n.Text, n.Text)
		}
		return nil, errAt(n.tok, "there is no %s( )", n.Text)
	}
	out := &Node{Op: OpFact, Text: n.Text, tok: n.tok, m: &matcher{fact: f}}
	given := make([]Arg, 0, len(n.Args))
	for _, a := range n.Args {
		v, err := c.expandValue(a.Value, in, depth)
		if err != nil {
			return nil, err
		}
		given = append(given, Arg{a.Name, v})
	}
	var err error
	out.Args, err = c.args(n.Text, f.Params, given, n.tok)
	return out, err
}

func (c *checker) compare(n *Node, in *scope, depth int) (*Node, error) {
	left := n.Kids[0]
	l, err := c.expand(left, in, depth)
	if err != nil {
		return nil, err
	}
	var words []string
	if l.m.fact == nil && l.Op != OpRef {
		return nil, errAt(left.tok, "only a fact or a variable can be compared, as in method == POST")
	}
	if l.m.fact != nil {
		words = l.m.fact.Words
	}
	right := n.Kids[1]
	if right, err = c.expandValue(right, in, depth); err != nil {
		return nil, err
	}
	v, err := c.value(right, words)
	if err != nil {
		return nil, err
	}
	want := l.m.value.Kind
	if l.m.fact != nil {
		want = l.m.fact.Kind
	}
	one := v
	if len(v.List) > 0 {
		one = v.List[0]
	}
	switch {
	case (n.Text == "in") != (v.List != nil || v.Range):
		return nil, errAt(right.tok, "in goes with a list or a range, as in in [GET, POST] or in 400..499")
	case n.Text == "matches" && v.Kind != Text && v.re == nil:
		return nil, errAt(right.tok, `matches goes with "a text with *" or a /regular expression/`)
	case n.Text == "contains" && v.Kind != Text:
		return nil, errAt(right.tok, "contains goes with a text in quotation marks")
	case n.Text != "matches" && want != one.Kind:
		return nil, errAt(right.tok, "%s is a %s: this is a %s", left.Text, want, one.Kind)
	}
	if n.Text == "matches" && v.re == nil {
		v.re = regexp.MustCompile("(?s)^" + strings.ReplaceAll(regexp.QuoteMeta(v.Text), `\*`, ".*") + "$")
	}
	return &Node{Op: OpCompare, Text: n.Text, Kids: []*Node{l, right}, tok: n.tok, m: &matcher{value: v}}, nil
}

// site compiles a pattern for names with its path.
func (c *checker) site(text string, t token) (*Node, error) {
	n := &Node{Op: OpSite, Text: text, tok: t, m: &matcher{}}
	host, path := text, ""
	if text[0] != '/' {
		if i := strings.IndexByte(text, '/'); i >= 0 {
			host, path = text[:i], text[i:]
		}
		if n.m.named = host == "*"; n.m.named {
			host = "**" // the pattern is not asked: Set.named is
		}
		if strings.Contains(host, ":") || strings.ContainsAny(path, "?#") {
			return nil, errAt(t, `no port and no ? here: write port == 8443, or param("id") == "1"`)
		}
	}
	p, err := match.Parse(host)
	if err == nil && p.Mistake() != "" {
		err = fmt.Errorf("%s", p.Mistake())
	}
	if err != nil {
		return nil, errAt(t, "%v", err)
	}
	n.m.site = p
	if path != "" && path != "/" {
		n.m.path = pathRe(path)
	}
	return n, nil
}

// pathRe: * is any text up to the next /, at the end any text; ** any text. A
// path without a * at its end also has all that is below it.
func pathRe(path string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	path = strings.TrimRight(path, "/")
	for i := 0; i < len(path); i++ {
		switch {
		case path[i] != '*':
			b.WriteString(regexp.QuoteMeta(path[i : i+1]))
		case i+1 < len(path) && path[i+1] == '*':
			b.WriteString(".*")
			i++
		case i+1 == len(path):
			b.WriteString(".*")
		default:
			b.WriteString("[^/]*")
		}
	}
	if !strings.HasSuffix(path, "*") {
		b.WriteString("(?:/.*)?")
	}
	return regexp.MustCompile(b.String() + "$")
}

// Value is what a fact is, or what it is compared with.
type Value struct {
	Kind Kind
	Text string
	Num  float64 // also Bool, Long (seconds), Speed (bytes a second), Time (minutes)
	List []Value
	// Range: Num to To.
	Range bool
	To    float64
	re    *regexp.Regexp
}

// Yes is a Bool.
func Yes(b bool) Value {
	if b {
		return Value{Kind: Bool, Num: 1}
	}
	return Value{Kind: Bool}
}

var (
	speedRe = regexp.MustCompile(`^([0-9]+)(KB|MB|Kbit|Mbit)$`)
	longRe  = regexp.MustCompile(`^([0-9]+)(ms|s|m|h|d)$`)
	timeRe  = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)
)

func (c *checker) value(n *Node, words []string) (Value, error) {
	switch n.Op {
	case OpText:
		if n.Fills {
			return Value{}, errAt(n.tok, "this has to be known when saving: a var or a part of the request goes only in what an action writes")
		}
		return Value{Kind: Text, Text: n.Text}, nil
	case OpRegex:
		flags := ""
		if n.Fold {
			flags = "(?i)"
		}
		re, err := match.CompileRegexp(flags, n.Text)
		if err != nil {
			return Value{}, errAt(n.tok, "%v", err)
		}
		return Value{Kind: Text, Text: n.Text, re: re}, nil
	case OpList:
		v := Value{}
		for _, k := range n.Kids {
			x, err := c.value(k, words)
			if err != nil {
				return v, err
			}
			if len(v.List) > 0 && v.List[0].Kind != x.Kind || x.List != nil {
				return v, errAt(k.tok, "a list has values of one kind")
			}
			v.List, v.Kind = append(v.List, x), x.Kind
		}
		if v.List == nil {
			return v, errAt(n.tok, "this list is empty")
		}
		return v, nil
	case OpWord, OpFact:
		if len(n.Args) == 0 {
			return c.wordValue(n, words)
		}
	}
	return Value{}, errAt(n.tok, "a value goes here: a number, a word, or a text in quotation marks")
}

func (c *checker) wordValue(n *Node, words []string) (Value, error) {
	s := n.Text
	if a, b, ok := strings.Cut(s, ".."); ok {
		x, err := c.wordValue(&Node{Text: a, tok: n.tok}, nil)
		y, err2 := c.wordValue(&Node{Text: b, tok: n.tok}, nil)
		if err != nil || err2 != nil || x.Kind != y.Kind || x.Kind == Word || x.Kind == Bool {
			return x, errAt(n.tok, "a range has two numbers or times, as in 400..499 or 22:00..07:00")
		}
		x.Range, x.To = true, y.Num
		return x, nil
	}
	if v, err := strconv.ParseFloat(s, 64); err == nil && s[0] >= '0' && s[0] <= '9' {
		return Value{Kind: Number, Num: v}, nil
	}
	if m := timeRe.FindStringSubmatch(s); m != nil {
		h, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi(m[2])
		return Value{Kind: Time, Num: float64(h*60 + mi)}, nil
	}
	if m := longRe.FindStringSubmatch(s); m != nil {
		x, _ := strconv.ParseFloat(m[1], 64)
		unit := map[string]time.Duration{"ms": time.Millisecond, "s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[m[2]]
		return Value{Kind: Long, Num: x * unit.Seconds()}, nil
	}
	if m := speedRe.FindStringSubmatch(s); m != nil {
		x, _ := strconv.ParseFloat(m[1], 64)
		return Value{Kind: Speed, Num: x * map[string]float64{"KB": 1e3, "MB": 1e6, "Kbit": 125, "Mbit": 125e3}[m[2]]}, nil
	}
	switch s {
	case "true", "false":
		return Yes(s == "true"), nil
	case "forever":
		return Value{Kind: Long, Num: -1}, nil
	}
	if words != nil && !slices.Contains(words, s) {
		return Value{}, errAt(n.tok, "%q is none of %s", s, strings.Join(words, ", "))
	}
	return Value{Kind: Word, Text: s}, nil
}
