package match

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// Groups: several names in one rule.
//
//	(a.com|b.com)              a.com and b.com, each as if it stood alone
//	=(www|api).example.com     exactly www.example.com and api.example.com
//	!*.(a|b).example.com       both left out
//
// A group is written out before the rule is read: the rule stands for each of
// the names that come of it. It may be anywhere in a rule for names, also in an
// expression, and there may be several; it is none in a regular expression,
// which has | itself. A comma never stands in one: (a.com, b.com) is and:.

// maxNames is how many names one rule may stand for.
const maxNames = 100

// maxRuleNames is how many the groups of one expression may stand for together.
const maxRuleNames = 1000

var (
	errGroupMany  = fmt.Errorf("the parentheses stand for more than %d names: write several lines", maxNames)
	errGroupTotal = fmt.Errorf("the parentheses stand for more than %d names together: write several rules", maxRuleNames)
	errGroupEmpty = errors.New("a name is missing in the parentheses, as in (a.com|b.com)")
	errGroupIn    = errors.New("parentheses with | have only names in them, as in (a.com|b.com), and no other parentheses")
	errGroupIP    = errors.New("only names go in parentheses with |: write a line for each address")
)

// groupEnd returns where the group that starts at s[i] ends, behind its
// parenthesis; 0: there is none. (/a|b/) is a regular expression in
// parentheses.
func groupEnd(s string, i int) int {
	if s[i] != '(' {
		return 0
	}
	n := strings.IndexAny(s[i+1:], "(),;#\n")
	if n < 0 || s[i+1+n] != ')' {
		return 0
	}
	in := s[i+1 : i+1+n]
	if !strings.Contains(in, "|") || strings.HasPrefix(strings.TrimSpace(in), "/") {
		return 0
	}
	return i + n + 2
}

// HasGroup reports whether a rule for names has a group. s has no command in
// front.
func HasGroup(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "re:") {
		return false
	}
	for i := range len(s) {
		if groupEnd(s, i) > 0 {
			return true
		}
	}
	return false
}

// bareName is a name as it is compared: without what a web address has around it.
func bareName(s string) string {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if i := strings.IndexAny(s, "/:"); i >= 0 {
		s = s[:i]
	}
	return s
}

// normalizeGroups is Normalize for a rule with groups, in lower case.
func normalizeGroups(s string) string {
	prefix := ""
	if strings.HasPrefix(s, "=") {
		prefix, s = "=", strings.TrimSpace(s[1:])
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	var b strings.Builder
	for i := 0; i < len(s); {
		end := groupEnd(s, i)
		if end == 0 {
			if s[i] == '/' || s[i] == ':' {
				break
			}
			b.WriteByte(s[i])
			i++
			continue
		}
		names := strings.Split(s[i+1:end-1], "|")
		for k, n := range names {
			names[k] = bareName(strings.TrimSpace(n))
		}
		b.WriteString("(" + strings.Join(names, "|") + ")")
		i = end
	}
	return prefix + strings.TrimSuffix(b.String(), ".")
}

// writeOut returns the rules that a normalized rule with groups stands for.
func writeOut(s string) ([]string, error) {
	out := []string{""}
	add := func(texts ...string) error {
		if len(out)*len(texts) > maxNames {
			return errGroupMany
		}
		next := make([]string, 0, len(out)*len(texts))
		for _, a := range out {
			for _, b := range texts {
				next = append(next, a+b)
			}
		}
		out = next
		return nil
	}
	from := 0
	for i := 0; i < len(s); {
		end := groupEnd(s, i)
		if end == 0 {
			i++
			continue
		}
		names := strings.Split(s[i+1:end-1], "|")
		for _, n := range names {
			if n == "" {
				return nil, errGroupEmpty
			}
		}
		if err := errors.Join(add(s[from:i]), add(names...)); err != nil {
			return nil, errGroupMany
		}
		i, from = end, end
	}
	return out, add(s[from:])
}

// parseGroups reads a normalized rule with groups, without ! or a command.
func parseGroups(s string) (*Expr, error) {
	rules, err := writeOut(s)
	if err != nil {
		return nil, err
	}
	x := &Expr{Op: "or"}
	for _, r := range rules {
		if strings.ContainsAny(r, "()|!") {
			return nil, errGroupIn
		}
		p, err := Parse(r)
		if err != nil {
			return nil, err
		}
		if m := p.Mistake(); m != "" {
			return nil, errors.New(m)
		}
		switch p.Kind {
		case Suffix, Subdomains, Exact, Glob, Keyword:
		default:
			return nil, errGroupIn
		}
		if p.Drop || p.Session || p.To != "" {
			return nil, errGroupIn
		}
		if net.ParseIP(p.Value) != nil {
			return nil, errGroupIP
		}
		x.Kids = append(x.Kids, &Expr{Op: "atom", Atom: &p})
	}
	return x, nil
}

// Names is about how many names the groups in a line stand for together, at
// least 1. It is told from the text alone.
func Names(line string) int {
	n := 1
	for i := 0; i < len(line); {
		end := groupEnd(line, i)
		if end == 0 {
			i++
			continue
		}
		if n *= strings.Count(line[i:end], "|") + 1; n > maxNames {
			return maxNames // with more it is refused
		}
		i = end
	}
	return n
}
