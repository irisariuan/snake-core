package match

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
)

// Conditional rules:
//
//	if:COND;then:ACTION;else:ACTION;finally:ACTION
//
// else: and finally: are optional. ACTION is route[options]:EXPR (the
// names' answers start sessions through the tunnel for the device) or
// drop[options]:EXPR (they start drop sessions, blocking the addresses for
// the device); options as for session[...]: (ttl, onlookup, share).
//
// The if: part's names are routed like plain rules, for every device; the
// addresses they resolve to are remembered per atom. When a device looks
// up a name of a branch, the condition is evaluated for that device: it
// holds while the device has a live connection to an address of the
// condition's atoms (not: negates). If it holds, then: names get then:'s
// action, otherwise else: names get else:'s action; finally: names get
// finally:'s action either way, unless the branch taken also has the name.
//
// A plain route[options]:EXPR (no if:) always starts sessions (like
// session:, with expressions). The old form route[options]:EXPR;if:COND is
// read as if:COND;then:route[options]:EXPR.
//
// EXPR and COND are a domain rule (suffix, .sub, =exact, glob, ~keyword,
// /regex/), or a modifier: not:EXPR, and:(EXPR, EXPR, ...),
// or:(EXPR, EXPR, ...), or (EXPR) / (EXPR, EXPR, ...) for and:. (a.com|b.com)
// is a group (see group.go). A rule may
// span lines: it continues after a line ending in ";", before a line
// starting with ";" or then:/else:/finally:, and while parentheses are open.

// RoutePrefix starts an unconditional session rule with expressions.
const RoutePrefix = "route:"

// IfPrefix starts a conditional rule.
const IfPrefix = "if:"

// Branch actions.
const (
	ActRoute = "route"
	ActDrop  = "drop"
)

// Expr is a parsed condition or name expression.
type Expr struct {
	Op   string   `json:"op"` // atom, not, and, or
	Atom *Pattern `json:"atom,omitempty"`
	ID   int      `json:"id,omitempty"` // atom number within its expression (1-based)
	Kids []*Expr  `json:"kids,omitempty"`
	nots bool     // a not: is part of it
}

// MatchName evaluates the expression against one name.
func (x *Expr) MatchName(name string) bool {
	return x.Eval(func(a *Expr) bool { return a.Atom.Match(name) })
}

// Eval evaluates the expression with atom truth values from f.
func (x *Expr) Eval(f func(atom *Expr) bool) bool {
	switch x.Op {
	case "atom":
		return f(x)
	case "not":
		return !x.Kids[0].Eval(f)
	case "and":
		for _, k := range x.Kids {
			if !k.Eval(f) {
				return false
			}
		}
		return true
	case "or":
		for _, k := range x.Kids {
			if k.Eval(f) {
				return true
			}
		}
	}
	return false
}

// Positive lists the atoms not under a not: (an odd number of them).
func (x *Expr) Positive() []*Expr {
	var out []*Expr
	var walk func(e *Expr, neg bool)
	walk = func(e *Expr, neg bool) {
		switch e.Op {
		case "atom":
			if !neg {
				out = append(out, e)
			}
		case "not":
			walk(e.Kids[0], !neg)
		default:
			for _, k := range e.Kids {
				walk(k, neg)
			}
		}
	}
	walk(x, false)
	return out
}

// All lists every atom.
func (x *Expr) All() []*Expr {
	var out []*Expr
	var walk func(e *Expr)
	walk = func(e *Expr) {
		if e.Op == "atom" {
			out = append(out, e)
		}
		for _, k := range e.Kids {
			walk(k)
		}
	}
	walk(x)
	return out
}

// Action is one branch of a conditional rule.
type Action struct {
	Kind string `json:"kind"` // route or drop
	Opts Opts   `json:"opts,omitempty"`
	Expr *Expr  `json:"expr"`
}

// Match reports whether the branch has the name.
func (a *Action) Match(name string) bool { return a != nil && a.Expr.MatchName(name) }

// Pattern is the names of the branch as a rule.
func (a *Action) Pattern() Pattern { return Pattern{Raw: a.Kind, Kind: Expression, expr: a.Expr} }

// Plain is the rule for the same names without what it does with them.
func (p Pattern) Plain() Pattern {
	return Pattern{Raw: p.Raw, Kind: p.Kind, Negate: p.Negate, Value: p.Value, Base: p.Base, re: p.re, expr: p.expr}
}

// Route is a parsed conditional rule (or a plain route: rule: no If, the
// action in Then).
type Route struct {
	Raw     string  `json:"raw"`
	If      *Expr   `json:"if,omitempty"` // nil: always
	Then    *Action `json:"then"`
	Else    *Action `json:"else,omitempty"`
	Finally *Action `json:"finally,omitempty"`
	// Glued is the mistake of a rule that can only be read as older versions
	// did, with the names of two lines as one: "" for others.
	Glued string `json:"-"`
}

// Branches lists the rule's actions.
func (r *Route) Branches() []*Action {
	var out []*Action
	for _, a := range []*Action{r.Then, r.Else, r.Finally} {
		if a != nil {
			out = append(out, a)
		}
	}
	return out
}

// MatchName reports whether a branch has the name.
func (r *Route) MatchName(name string) bool {
	for _, a := range r.Branches() {
		if a.Match(name) {
			return true
		}
	}
	return false
}

// Pick returns the action for a name when the condition is (not) met:
// then: (or else:) first, then finally:. Nil: nothing to do.
func (r *Route) Pick(cond bool, names ...string) *Action {
	return r.pick(cond, names, func(*Action) bool { return true })
}

// PickReverse is Pick for the reverse DNS names of an address: only actions
// with matchreversedns=1 go by them.
func (r *Route) PickReverse(cond bool, names ...string) *Action {
	return r.pick(cond, names, func(a *Action) bool { return a.Opts.ReverseDNS })
}

func (r *Route) pick(cond bool, names []string, may func(*Action) bool) *Action {
	branch := r.Then
	if !cond {
		branch = r.Else
	}
	for _, a := range []*Action{branch, r.Finally} {
		if a == nil || !may(a) {
			continue
		}
		for _, n := range names {
			if n != "" && a.Match(n) {
				return a
			}
		}
	}
	return nil
}

// HasDrop reports whether a branch drops.
func (r *Route) HasDrop() bool {
	for _, a := range r.Branches() {
		if a.Kind == ActDrop {
			return true
		}
	}
	return false
}

// BlocksDNS reports whether a branch has blockdns=1 (with names: one that
// has such a name).
func (r *Route) BlocksDNS(names ...string) bool {
	for _, a := range r.Branches() {
		if a.Opts.BlockDNS && (len(names) == 0 || slices.ContainsFunc(names, a.Match)) {
			return true
		}
	}
	return false
}

// ReverseDNS reports whether a branch has matchreversedns=1.
func (r *Route) ReverseDNS() bool {
	return slices.ContainsFunc(r.Branches(), func(a *Action) bool { return a.Opts.ReverseDNS })
}

// ReverseSteps lists the steps with an action that takes one of the reverse
// DNS names of an address, top to bottom.
func ReverseSteps(steps []Step, names ...string) []Step {
	var out []Step
	for _, st := range steps {
		if st.Route != nil && slices.ContainsFunc(st.Route.Branches(), func(a *Action) bool {
			return a.Opts.ReverseDNS && slices.ContainsFunc(names, a.Match)
		}) {
			out = append(out, st)
		}
	}
	return out
}

// CondHit says an address belongs to atom Atom of the if: part of Rule.
type CondHit struct {
	Rule string `json:"rule"`
	Atom int    `json:"atom"`
}

// IsRoute reports whether a rule (or its first line) is a conditional
// (if:) or route: rule.
func IsRoute(s string) bool {
	t := strings.TrimSpace(s)
	if len(t) > 3 && strings.EqualFold(t[:3], IfPrefix) {
		return true
	}
	return len(t) > 5 && strings.EqualFold(t[:5], "route") && (t[5] == ':' || t[5] == '[')
}

// normalizeRoute keeps a rule's text as written (atoms are normalized when
// parsed), without comments and trailing spaces; the old route:...;if:...
// form is rewritten as if:...;then:route:....
func normalizeRoute(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		lead := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
		l = stripPart(l)
		if l == "" {
			continue
		}
		if len(out) == 0 {
			// Canonical command prefix: route: or route[options]:
			if opts, _, rest, ok := splitCmd(l, "route"); ok {
				if o, err := parseOpts(opts); err == nil {
					l = cmdPrefix("route", o) + rest
				}
			}
			out = append(out, l)
			continue
		}
		out = append(out, lead+l)
	}
	text := strings.Join(out, "\n")
	if conv, ok := convertLegacy(text); ok {
		return conv
	}
	return text
}

// joinLines makes one line of a rule's lines. Between the parts of a list
// ( ... ) a line's end stands for a comma that was left out: without one the
// names of two lines would become one name.
func joinLines(text string) string { return join(text, true) }

// glueLines is joinLines without the commas, as in older versions. A saved
// rule that is only right this way must still load: one wrong rule and a
// router does not start.
func glueLines(text string) string { return join(text, false) }

func join(text string, commas bool) string {
	var b strings.Builder
	depth, last := 0, byte(0)
	for _, l := range strings.Split(text, "\n") {
		if l = stripPart(l); l == "" {
			continue
		}
		switch {
		case b.Len() == 0:
		case startsBranch(l):
			// A line starting a branch needs no ";" before it.
			if last != ';' {
				b.WriteByte(';')
			}
		case commas && depth > 0 && !strings.ContainsRune("(,;:|", rune(last)) && !strings.ContainsRune("),;:|", rune(l[0])):
			b.WriteByte(',')
		}
		b.WriteString(l)
		depth, last = depth+Parens(l), l[len(l)-1]
	}
	return b.String()
}

// IsLegacyRoute reports whether text is the old route:EXPR;if:COND form.
func IsLegacyRoute(text string) bool {
	_, ok := convertLegacy(text)
	return ok
}

// ConvertLegacy rewrites the old route[options]:EXPR;if:COND form as
// if:COND;then:route[options]:EXPR.
func ConvertLegacy(text string) (string, bool) { return convertLegacy(text) }

func convertLegacy(text string) (string, bool) {
	joined := joinLines(text)
	conv, ok := convertJoined(text, joined)
	if old := glueLines(text); !ok && old != joined {
		return convertJoined(text, old)
	}
	return conv, ok
}

func convertJoined(text, joined string) (string, bool) {
	opts, _, rest, ok := splitCmd(joined, "route")
	if !ok {
		return "", false
	}
	o, err := parseOpts(opts)
	if err != nil {
		return "", false
	}
	p := &exprParser{s: rest}
	if _, err := p.expr(); err != nil {
		return "", false
	}
	exprText := strings.TrimSpace(rest[:p.i])
	if !p.eat(";") || !p.eat(IfPrefix) {
		return "", false
	}
	condText := strings.TrimSpace(rest[p.i:])
	if _, err := (&exprParser{s: condText}).expr(); err != nil {
		return "", false
	}
	sep := ";"
	if strings.Contains(strings.TrimSpace(text), "\n") {
		sep = ";\n"
	}
	return IfPrefix + condText + sep + "then:" + cmdPrefix(ActRoute, o) + exprText, true
}

// ParseRoute parses a conditional or route: rule (possibly spanning lines).
func ParseRoute(text string) (*Route, error) {
	norm := normalizeRoute(text)
	s := joinLines(norm)
	r, err := parseRoute(norm, s)
	if err != nil {
		if old := glueLines(norm); old != s {
			if r, e := parseRoute(norm, old); e == nil {
				r.Glued = err.Error()
				return r, nil
			}
		}
	}
	return r, err
}

// parseRoute parses the rule norm, whose lines are joined in s.
func parseRoute(norm, s string) (*Route, error) {
	r := &Route{Raw: norm}
	if len(s) >= 3 && strings.EqualFold(s[:3], IfPrefix) {
		p := &exprParser{s: s[3:]}
		var err error
		if r.If, err = p.expr(); err != nil {
			return nil, fmt.Errorf("if: %v", err)
		}
		if !p.eat(";") || !p.eat("then:") {
			return nil, fmt.Errorf("expected ;then:ACTION after the if: condition (if:COND;then:route:EXPR)")
		}
		if r.Then, err = p.action("then"); err != nil {
			return nil, err
		}
		for _, br := range []string{"else", "finally"} {
			save := p.i
			if !p.eat(";") {
				break
			}
			if !p.eat(br + ":") {
				p.i = save
				continue
			}
			a, err := p.action(br)
			if err != nil {
				return nil, err
			}
			if br == "else" {
				r.Else = a
			} else {
				r.Finally = a
			}
		}
		p.eat(";")
		if p.i < len(p.s) {
			rest := p.s[p.i:]
			lo := strings.ToLower(strings.TrimLeft(rest, " \t;"))
			for _, kw := range []string{"then:", "else:", "finally:", "if:"} {
				if strings.HasPrefix(lo, kw) {
					return nil, fmt.Errorf("unexpected %q: the parts go in the order if:, then:, else:, finally:, each once", rest)
				}
			}
			return nil, fmt.Errorf("unexpected %q at the end", rest)
		}
		number(r.If)
		if len(r.If.Positive()) == 0 {
			return nil, fmt.Errorf("if: needs at least one condition that is not negated")
		}
		for _, a := range r.Branches() {
			number(a.Expr)
		}
		return r, nil
	}
	opts, _, rest, ok := splitCmd(s, "route")
	if !ok {
		return nil, fmt.Errorf("a conditional rule starts with if: (if:COND;then:route:EXPR) or route:")
	}
	o, err := parseOpts(opts)
	if err != nil {
		return nil, fmt.Errorf("route[...]: %v", err)
	}
	if o.Type != "" {
		return nil, fmt.Errorf("route[...]: type= is for drop rules and drop actions")
	}
	if o.BlockDNS {
		return nil, fmt.Errorf("route[...]: blockdns= is for drop rules and drop actions")
	}
	p := &exprParser{s: rest}
	r.Then = &Action{Kind: ActRoute, Opts: o}
	if r.Then.Expr, err = p.expr(); err != nil {
		return nil, fmt.Errorf("route: %v", err)
	}
	p.eat(";")
	if p.i < len(p.s) {
		return nil, fmt.Errorf("unexpected %q at the end", p.s[p.i:])
	}
	number(r.Then.Expr)
	return r, nil
}

// action parses route[options]:EXPR or drop[options]:EXPR.
func (p *exprParser) action(part string) (*Action, error) {
	p.skip()
	rest := p.s[p.i:]
	for _, kind := range []string{ActRoute, ActDrop} {
		opts, _, after, ok := splitCmd(rest, kind)
		if !ok {
			continue
		}
		o, err := parseOpts(opts)
		if err != nil {
			return nil, fmt.Errorf("%s: %s[...]: %v", part, kind, err)
		}
		if o.Type != "" && kind != ActDrop {
			return nil, fmt.Errorf("%s: %s[...]: type= is for drop actions", part, kind)
		}
		if o.BlockDNS && kind != ActDrop {
			return nil, fmt.Errorf("%s: %s[...]: blockdns= is for drop actions", part, kind)
		}
		if o.ReverseDNS && kind != ActRoute {
			return nil, fmt.Errorf("%s: %s[...]: matchreversedns= is for route actions", part, kind)
		}
		p.i = len(p.s) - len(after)
		x, err := p.expr()
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %v", part, kind, err)
		}
		return &Action{Kind: kind, Opts: o, Expr: x}, nil
	}
	return nil, fmt.Errorf("%s: needs an action: route[options]:EXPR or drop[options]:EXPR", part)
}

func number(x *Expr) {
	n := 0
	var walk func(e *Expr)
	walk = func(e *Expr) {
		if e.Op == "atom" {
			n++
			e.ID = n
		}
		for _, k := range e.Kids {
			walk(k)
		}
	}
	walk(x)
}

type exprParser struct {
	s     string
	i     int
	names int // of its groups
}

func (p *exprParser) skip() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *exprParser) eat(tok string) bool {
	p.skip()
	if len(p.s)-p.i >= len(tok) && strings.EqualFold(p.s[p.i:p.i+len(tok)], tok) {
		p.i += len(tok)
		return true
	}
	return false
}

func (p *exprParser) expr() (*Expr, error) {
	if p.skip(); p.i < len(p.s) && groupEnd(p.s, p.i) > 0 {
		return p.atom()
	}
	switch {
	case p.eat("not:"):
		k, err := p.expr()
		if err != nil {
			return nil, err
		}
		return &Expr{Op: "not", Kids: []*Expr{k}, nots: true}, nil
	case p.eat("and:"):
		return p.list("and")
	case p.eat("or:"):
		return p.list("or")
	case p.eat("("):
		// (x) groups; (x, y, ...) is and:(x, y, ...).
		x := &Expr{Op: "and"}
		for {
			k, err := p.expr()
			if err != nil {
				return nil, err
			}
			x.Kids = append(x.Kids, k)
			x.nots = x.nots || k.nots
			if p.eat(",") {
				continue
			}
			if p.eat(")") {
				break
			}
			return nil, fmt.Errorf("expected , or )")
		}
		if len(x.Kids) == 1 {
			return x.Kids[0], nil
		}
		return x, nil
	}
	return p.atom()
}

func (p *exprParser) list(op string) (*Expr, error) {
	if !p.eat("(") {
		return nil, fmt.Errorf("%s: needs ( ... ), e.g. %s:(a.com, b.com)", op, op)
	}
	x := &Expr{Op: op}
	for {
		k, err := p.expr()
		if err != nil {
			return nil, err
		}
		x.Kids = append(x.Kids, k)
		x.nots = x.nots || k.nots
		if p.eat(",") {
			continue
		}
		if p.eat(")") {
			break
		}
		return nil, fmt.Errorf("expected , or ) in %s:( ... )", op)
	}
	return x, nil
}

// beforeGroups reads what stands in parentheses as it was read before there
// were groups: a | was part of the name, or of what is cut off behind a / or :.
// Saved rules must still load, and do what they did. wrong is said of it; nil:
// it was refused.
func beforeGroups(in, wrong string) *Expr {
	p := &exprParser{s: in}
	x, err := p.expr()
	if p.skip(); err != nil || p.i < len(p.s) {
		return nil
	}
	for _, a := range x.All() {
		a.Atom.wrong = wrong
	}
	return x
}

// Mistake says what is wrong with a rule that parses, as Pattern.Mistake.
func (r *Route) Mistake() string {
	all := []*Expr{r.If}
	for _, a := range r.Branches() {
		all = append(all, a.Expr)
	}
	for _, x := range all {
		if m := x.mistake(); m != "" {
			return m
		}
	}
	return ""
}

func (x *Expr) mistake() string {
	if x == nil {
		return ""
	}
	for _, a := range x.All() {
		if a.Atom != nil && a.Atom.wrong != "" {
			return a.Atom.wrong
		}
	}
	return ""
}

// MistakeIn is the Mistake of a rule, whatever kind it is. "" too: it cannot
// be read.
func MistakeIn(rule string) string {
	if IsRoute(rule) {
		if r, err := ParseRoute(rule); err == nil {
			return r.Mistake()
		}
		return ""
	}
	if p, err := Parse(rule); err == nil {
		return p.Mistake()
	}
	return ""
}

func (p *exprParser) atom() (*Expr, error) {
	p.skip()
	start := p.i
	if p.i < len(p.s) && p.s[p.i] == '/' {
		// /regex/: up to the next unescaped slash.
		p.i++
		for p.i < len(p.s) && p.s[p.i] != '/' {
			if p.s[p.i] == '\\' {
				p.i++
			}
			p.i++
		}
		if p.i >= len(p.s) {
			return nil, fmt.Errorf("unterminated /regex/")
		}
		p.i++
	} else {
		for p.i < len(p.s) {
			if end := groupEnd(p.s, p.i); end > 0 {
				p.i = end
				continue
			}
			if strings.IndexByte(",(); \t", p.s[p.i]) >= 0 {
				break
			}
			p.i++
		}
	}
	text := p.s[start:p.i]
	if text == "" {
		if p.i < len(p.s) {
			return nil, fmt.Errorf("expected a domain rule at %q", p.s[p.i:])
		}
		return nil, fmt.Errorf("expected a domain rule")
	}
	lo := strings.ToLower(text)
	for _, addr := range []string{"asn:", "cidr:", "ip:"} {
		if strings.HasPrefix(lo, addr) {
			return nil, addressErr(text)
		}
	}
	for _, bad := range []string{"re:", "drop:", "drop[", "session:", "session[", "route:", "route[", "if:", "then:", "else:", "finally:", "redirect:", "extension:", "extension[", "!"} {
		if strings.HasPrefix(lo, bad) {
			return nil, fmt.Errorf("%q: only domain rules (and not:, and:, or:) go in an expression; write regexes as /.../", text)
		}
	}
	pat, err := Parse(text)
	if err == nil && pat.wrong != "" {
		err = errors.New(pat.wrong)
	}
	if err != nil && groupEnd(text, 0) == len(text) {
		if x := beforeGroups(text[1:len(text)-1], fmt.Sprintf("%q: %v", text, err)); x != nil {
			return x, nil
		}
	}
	if err != nil {
		addr, _, _ := strings.Cut(text, "/")
		if net.ParseIP(addr) != nil {
			return nil, addressErr(text)
		}
		return nil, fmt.Errorf("%q: %v", text, err)
	}
	if pat.Kind == Expression {
		if p.names += len(pat.expr.Kids); p.names > maxRuleNames {
			return nil, errGroupTotal
		}
		return pat.expr, nil // each name is an atom, as in or:( )
	}
	return &Expr{Op: "atom", Atom: &pat}, nil
}

// Logical is one rule built from one or more lines.
type Logical struct {
	First int    // index of its first line
	Text  string // its lines, joined with newlines
}

// isExprRule reports whether a rule (or its first line) can span lines.
func isExprRule(s string) bool { return IsRoute(s) || IsDropExpr(s) }

// Group joins the lines of multi-line rules. An if: or route: rule
// continues after a line ending in ";", before a line starting with ";",
// then:, else: or finally:, and while its parentheses (outside /regexes/)
// are open; a drop: rule with an expression only while they are open.
// Other lines stay as they are.
func Group(lines []string) []Logical {
	var out []Logical
	for i := 0; i < len(lines); i++ {
		first := StripComment(lines[i])
		if !isExprRule(first) {
			out = append(out, Logical{First: i, Text: lines[i]})
			continue
		}
		route := IsRoute(first)
		parts := []string{lines[i]}
		j := i
		// Each line is looked at once: a rule can have thousands.
		depth, last := 0, ""
		see := func(entry string) {
			for _, l := range strings.Split(entry, "\n") {
				last = stripPart(l)
				depth += Parens(last)
			}
		}
		see(lines[i])
		for j+1 < len(lines) {
			next := stripPart(lines[j+1])
			if next == "" {
				if depth > 0 {
					j++
					see(lines[j])
					parts = append(parts, lines[j])
					continue
				}
				break
			}
			if depth > 0 || route && (strings.HasSuffix(last, ";") || strings.HasPrefix(next, ";") || startsBranch(next)) {
				j++
				see(lines[j])
				parts = append(parts, lines[j])
				continue
			}
			break
		}
		out = append(out, Logical{First: i, Text: strings.Join(parts, "\n")})
		i = j
	}
	return out
}

func startsBranch(s string) bool {
	lo := strings.ToLower(s)
	return strings.HasPrefix(lo, "then:") || strings.HasPrefix(lo, "else:") || strings.HasPrefix(lo, "finally:")
}

// stripPart is StripComment for a line of a rule with an expression, where a
// /regex/ can stand anywhere and be followed by a comment.
func stripPart(line string) string {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "#") {
		return ""
	}
	_, _, _, end, open := scan(line)
	if open {
		return StripComment(line)
	}
	return strings.TrimSpace(line[:end])
}

// Parens counts the parentheses line opens, less those it closes, outside
// /regexes/ and its comment.
func Parens(line string) int {
	depth, _, _, _, _ := scan(line)
	return depth
}

// Patterns counts the names with * or ? and the /regexes/ in a rule with an
// expression: each is tried and kept like a rule of its own. It reads the
// lines joined, both ways ParseRoute may.
func Patterns(rule string) int {
	_, n, names, _, _ := scan(joinLines(rule))
	_, old, _, _, _ := scan(glueLines(rule))
	return max(n+names/plainNames, old)
}

// plainNames of a group are about as much as one pattern.
const plainNames = 5

// commandRe is a command in front of a rule, with its options.
var commandRe = regexp.MustCompile(`^[A-Za-z]+(\([^)]*\))?(\[[^\]]*\])?:`)

// cutCommand cuts the command off a rule, or the app a rule is for, which can
// have parentheses within its own.
func cutCommand(rule string) (string, bool) {
	head := commandRe.FindString(rule)
	rest := rule[len(head):]
	if app := strings.TrimLeft(rest, " \t"); strings.EqualFold(head, "app:") && strings.HasPrefix(app, "(") {
		depth := 0
		for i := 0; i < len(app); i++ {
			switch app[i] {
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					return strings.CutPrefix(app[i+1:], ":")
				}
			}
		}
		return rule, false
	}
	return rest, head != ""
}

// Size is how many rules a line of a policy or list counts for: with groups it
// is kept as the names that these stand for.
func Size(rule string) int {
	if !strings.Contains(rule, "|") {
		return 1
	}
	for rest := rule; ; {
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "!"))
		if strings.HasPrefix(rest, "/") || len(rest) > 3 && strings.EqualFold(rest[:3], "re:") {
			return 1
		}
		if IsRoute(rest) {
			break
		}
		cut, ok := cutCommand(rest)
		if !ok {
			break
		}
		rest = cut
	}
	_, patterns, names, _, _ := scan(joinLines(rule))
	if names == 0 && !HasGroup(rule) {
		return 1
	}
	return max(1, patterns+names)
}

// startsPart reports whether a rule can follow word and a colon; after
// another word, as in a.example:/path, a / starts no /regex/.
func startsPart(word string) bool {
	if strings.HasSuffix(word, "]") { // route[ttl=5m]
		return true
	}
	return slices.ContainsFunc([]string{"not", "if", "route", "drop"}, func(w string) bool { return strings.EqualFold(w, word) })
}

// scan reads a line of an expression: the parentheses it opens, less those
// it closes, its patterns (see Patterns), the names that its other groups stand
// for, where its comment starts, and whether a /regex/ has no end.
// The line's own spaces around it do not count.
func scan(line string) (depth, patterns, plain, end int, inRe bool) {
	line = strings.TrimSpace(line)
	glob, names := false, 1 // whether the word has a * or ?, and how many names its groups stand for
	done := func() {
		if glob {
			patterns += names
		} else if names > 1 {
			plain += names
		}
	}
	prev, word, colon := byte(0), 0, false // where the word began, and whether not: or the like came last
	for k := 0; k < len(line); k++ {
		c := line[k]
		if n := groupEnd(line, k); n > 0 && !inRe {
			names = min(names*Names(line[k:n]), maxNames)
			glob = glob || strings.ContainsAny(line[k:n], "*?")
			k, prev = n-1, ')'
			continue
		}
		switch {
		case inRe:
			switch c {
			case '\\':
				k++ // as the parser: the next character is part of it
			case '/':
				inRe = false
			}
		case c == '/' && (prev == 0 || prev == '(' || prev == ',' || prev == ':' && colon):
			inRe = true
			patterns++
		case (c == '*' || c == '?') && !glob:
			glob = true
		case c == '#' && (k == 0 || line[k-1] == ' '):
			done()
			return depth, patterns, plain, k, false
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ':':
			colon = startsPart(line[word:k])
		}
		if c != ' ' && c != '\t' {
			prev = c
		}
		if strings.IndexByte("(),;: \t", c) >= 0 {
			done()
			word, glob, names = k+1, false, 1
		}
	}
	done()
	return depth, patterns, plain, len(line), inRe
}

// Lines groups lines and returns the logical rules' text.
func Lines(lines []string) []string {
	g := Group(lines)
	out := make([]string, len(g))
	for i, l := range g {
		out[i] = l.Text
	}
	return out
}
