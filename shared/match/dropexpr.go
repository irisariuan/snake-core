package match

import (
	"fmt"
	"net"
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
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "!"))
	_, _, rest, ok := splitCmd(s, "drop")
	rest = strings.TrimSpace(rest)
	return ok && (startsExpr(rest) || strings.HasPrefix(rest, "("))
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
		if net.ParseIP(a.Atom.Value) != nil {
			return p, fmt.Errorf("%q: an expression is about names; write a rule for addresses on a line of its own", a.Atom.Raw)
		}
	}
	p.Value = strings.TrimSpace(x.s)
	return p, nil
}

// matchIn is Match for one of names, the names of an answer.
func (p Pattern) matchIn(name string, names []string) bool {
	if p.Kind != Expression || len(names) < 2 {
		return p.Match(name)
	}
	return p.expr.matchIn(name, names, false)
}

// matchIn evaluates the expression for name; under a not: an atom holds
// when any of names matches it.
func (x *Expr) matchIn(name string, names []string, neg bool) bool {
	in := func(k *Expr) bool { return k.matchIn(name, names, neg) }
	switch x.Op {
	case "atom":
		if neg {
			return slices.ContainsFunc(names, x.Atom.Match)
		}
		return x.Atom.Match(name)
	case "not":
		return !x.Kids[0].matchIn(name, names, !neg)
	case "and":
		return !slices.ContainsFunc(x.Kids, func(k *Expr) bool { return !in(k) })
	}
	return slices.ContainsFunc(x.Kids, in)
}

// dropSuffixes lists the plain names whose block is part of the rule, and
// whether they are the whole rule: those dnsmasq can add to a set.
func (p Pattern) dropSuffixes() (names []string, all bool) {
	switch p.Kind {
	case Suffix:
		return []string{p.Value}, true
	case Expression:
		return p.expr.suffixes()
	}
	return nil, false
}

func (x *Expr) suffixes() (names []string, all bool) {
	switch x.Op {
	case "atom":
		return x.Atom.dropSuffixes()
	case "or":
		all = true
		for _, k := range x.Kids {
			n, a := k.suffixes()
			names, all = append(names, n...), all && a
		}
		return names, all
	}
	return nil, false
}
