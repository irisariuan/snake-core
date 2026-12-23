package match

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
)

// Drop rules with an expression:
//
//	drop:or:(ads.example, track.example)
//	drop[blockdns=1]:and:(~ads, not:ok.example)
//
// EXPR is that of if: and route: rules (see route.go), and the rule is a
// drop: rule like any other: it blocks for every device, before the
// session:, if: and route: rules, and takes the same options. It may span
// lines while its parentheses are open.
//
// An answer's names (the name asked for and those it is an alias of) are
// tried one by one, as for other rules. What not: excepts, it excepts for
// all of them, as an exclusion (!) does: the example above does not block
// ok.example when that is an alias of ads.cdn.example.

// startsExpr reports whether s starts with and:, or: or not:.
func startsExpr(s string) bool {
	for _, w := range []string{"and:", "or:", "not:"} {
		if len(s) >= len(w) && strings.EqualFold(s[:len(w)], w) {
			return true
		}
	}
	return false
}

// IsDropExpr reports whether a rule (or its first line) is a drop: rule
// with an expression, also with a wrong ! in front.
func IsDropExpr(s string) bool {
	s, neg := strings.CutPrefix(strings.TrimSpace(s), "!")
	_, _, rest, ok := splitCmd(strings.TrimSpace(s), "drop")
	rest = strings.TrimSpace(rest)
	// "! Drop: (old names" is a comment of an AdBlock list.
	comment := neg && strings.TrimLeft(s, " \t") != s
	return ok && (startsExpr(rest) || !comment && strings.HasPrefix(rest, "("))
}

// StartsDrop reports whether a line starts a drop: rule of several names,
// also with mistakes before its first parenthesis: drop:or(, drop or:(,
// drop [ttl=5m]:or:(, drop:drop:or:(.
func StartsDrop(line string) bool { return startsDropRe.MatchString(line) }

// OpensDrop reports whether a line starts a drop: rule of several names, also
// a wrong one, that goes on over the next lines. Who leaves such a rule out
// leaves out those lines too: their names would be routed.
func OpensDrop(line string) bool {
	line = StripComment(line)
	return Parens(line) > 0 && (IsDropExpr(line) || StartsDrop(line) || opensDropRe.MatchString(line) && !dropRegexRe.MatchString(line))
}

const (
	dropStart = `(?i)^!*(?:app\s*(?:\[[^\]]*\]|\([^)]*\))?\s*:\s*)?(?:session\s*(?:\[[^\]]*\])?\s*:\s*)?`
	dropWord  = `drop\s*(?:\[[^\]]*\])?\s*`
)

var (
	startsDropRe = regexp.MustCompile(dropStart + `(?:(?:` + dropWord + `:\s*)+(?:(?:and|or|not|if|route)\s*:?\s*)*|` + dropWord + `[;\s]\s*(?:and|or|not)\s*:?\s*)\(`)
	// The parenthesis stands where a name cannot have one, or the line goes
	// on after it or a comma. "drop:a.example (old" does neither.
	opensDropRe = regexp.MustCompile(dropStart + dropWord + `:(?:.*[:;!,]\s*\(|.*[(,]$)`)
	// Parens counts those of a re: rule too.
	dropRegexRe = regexp.MustCompile(dropStart + dropWord + `:\s*re:`)
)

func addressErr(text string) error {
	return fmt.Errorf("%q: an expression is about names; write a rule for addresses on a line of its own", text)
}

// normalizeDropExpr keeps the rule's text as written, as normalizeRoute
// does, but for comments and the options.
func normalizeDropExpr(s string) string {
	var out []string
	neg := ""
	for _, l := range strings.Split(s, "\n") {
		lead := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
		if l = StripComment(l); l == "" {
			continue
		}
		if len(out) > 0 {
			out = append(out, lead+l)
			continue
		}
		if strings.HasPrefix(l, "!") {
			neg, l = "!", strings.TrimSpace(l[1:])
		}
		opts, has, rest, _ := splitCmd(l, "drop")
		rest = strings.TrimSpace(rest)
		if o, err := parseOpts(opts); err == nil {
			l = cmdPrefix("drop", o) + rest
		} else if has {
			l = "drop[" + opts + "]:" + rest // Parse reports the option
		}
		out = append(out, neg+l)
	}
	return strings.Join(out, "\n")
}

// parseDropExpr parses the expression text of the drop: rule raw.
func parseDropExpr(raw, text string) (Pattern, error) {
	p := Pattern{Raw: raw, Drop: true, Kind: Expression}
	// Lines are joined with a space: a comma left out at a line's end is an
	// error, not one long name.
	x := &exprParser{s: strings.Join(strings.Fields(text), " ")}
	var err error
	if p.expr, err = x.expr(); err != nil {
		return p, err
	}
	x.skip()
	if x.i < len(x.s) {
		return p, fmt.Errorf("unexpected %q at the end", x.s[x.i:])
	}
	for _, a := range p.expr.All() {
		if (a.Atom.Kind == Suffix || a.Atom.Kind == Exact) && net.ParseIP(a.Atom.Value) != nil {
			return p, addressErr(a.Atom.Raw)
		}
	}
	p.Value = strings.TrimSpace(x.s)
	return p, nil
}

// Answer is the names of one answer: the name asked for and those it is
// an alias of. It is for one goroutine.
type Answer struct {
	names []string
	nots  map[*Expr]bool // results that all names share
}

// NewAnswer is the answer with these names.
func NewAnswer(names []string) *Answer { return &Answer{names: names} }

// MatchIn is Match for one of the names of the answer a (nil: it has no
// other).
func (p Pattern) MatchIn(name string, a *Answer) bool {
	if p.Kind != Expression || a == nil || len(a.names) < 2 {
		return p.Match(name)
	}
	return p.expr.matchIn(name, a, false)
}

// matchIn evaluates the expression for name; under a not: an atom holds
// when any name of the answer matches it.
func (x *Expr) matchIn(name string, a *Answer, neg bool) bool {
	in := func(k *Expr) bool { return k.matchIn(name, a, neg) }
	switch x.Op {
	case "atom":
		if neg {
			return slices.ContainsFunc(a.names, x.Atom.Match)
		}
		return x.Atom.Match(name)
	case "not":
		k := x.Kids[0]
		if neg || k.nots {
			return !k.matchIn(name, a, !neg)
		}
		// The same for every name: found out once.
		v, ok := a.nots[k]
		if !ok {
			if a.nots == nil {
				a.nots = map[*Expr]bool{}
			}
			v = k.matchIn(name, a, true)
			a.nots[k] = v
		}
		return !v
	case "and":
		return !slices.ContainsFunc(x.Kids, func(k *Expr) bool { return !in(k) })
	}
	return slices.ContainsFunc(x.Kids, in)
}

// Alternatives splits a rule with an or: into its parts. The rule matches
// a name when one of them does.
func (p Pattern) Alternatives() []Pattern {
	if p.Kind != Expression {
		return []Pattern{p}
	}
	var out []Pattern
	var walk func(x *Expr)
	walk = func(x *Expr) {
		switch x.Op {
		case "atom":
			out = append(out, *x.Atom)
		case "or":
			for _, k := range x.Kids {
				walk(k)
			}
		default:
			out = append(out, Pattern{Kind: Expression, expr: x})
		}
	}
	walk(p.expr)
	return out
}

// dropSuffixes lists the plain names whose block is part of the rule, and
// whether they are the whole rule: those dnsmasq can add to a set.
func (p Pattern) dropSuffixes() (names []string, all bool) {
	all = true
	for _, q := range p.Alternatives() {
		if q.Kind == Suffix {
			names = append(names, q.Value)
		} else {
			all = false
		}
	}
	return names, all
}
