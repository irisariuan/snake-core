// Package sitelist is the list of the sites whose HTTPS is intercepted: the
// lines of the rule format (package match) that say which names a site has.
// The client core and the router keep and read the list the same way.
//
// A line is any rule for names: example.com with its subdomains,
// =example.com, *.example.com, ~word, a regular expression, and ! in front
// to leave out what the rule matches, whatever else is listed. "*" and "**"
// are every site. What else the format has makes no sense here and is
// refused: rules that block, redirect or remember, and addresses, as a site
// is opened by its name.
//
// The settings keep the list in two fields. "domains" is the older one,
// which older versions know: names, "*" and "!name". Only a list that needs
// more goes in "site_rules", and then "domains" is empty: an older version
// opens no site then, rather than others than those chosen. See Fold.
package sitelist

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
)

// All is the line for every site.
const All = "*"

// Max is how many lines a list may have.
const Max = 10000

// What is wrong with a line.
var (
	errAll     = errors.New("this leaves out every site")
	errAction  = errors.New("this list only says which sites are opened: rules that block, redirect or depend on other sites go in a policy")
	errAddress = errors.New("sites are opened by their names: write a name here, not an address or a network number")
	errApp     = errors.New("this list counts for every app: write only the site")
)

// Wide is the warning for a rule that takes very many sites.
const Wide = "this opens very many sites, also those of banks and mail: leave some out with ! in front, such as !bank.example"

// Line is a line as it was read.
type Line struct {
	Pattern match.Pattern
	// Blank: an empty line or a comment.
	Blank bool
	// Warning: the line works, but maybe not as meant.
	Warning string
}

var appLine = regexp.MustCompile(`(?i)^!?\s*app\s*[:\[]`)

// Read reads a line.
func Read(line string) (Line, error) {
	s := match.StripComment(line)
	if s == "" {
		return Line{Blank: true}, nil
	}
	rest, not := strings.CutPrefix(s, "!")
	rest = strings.TrimSpace(rest)
	switch lo := strings.ToLower(rest); {
	case rest == "*" || rest == "**":
		if not {
			return Line{}, errAll
		}
		p, err := match.Parse("**")
		return Line{Pattern: p, Warning: Wide}, err
	case appLine.MatchString(s):
		return Line{}, errApp
	case strings.HasPrefix(lo, "asn:") || strings.HasPrefix(lo, "cidr:") || strings.HasPrefix(lo, "ip:") || address(rest):
		return Line{}, errAddress
	case match.IsRoute(rest) || match.IsDropExpr(rest) || match.IsRedirect(rest) || command.MatchString(rest):
		return Line{}, errAction
	}
	p, err := match.Parse(s)
	if err != nil {
		// A name of one word, such as nas, with what is below it: it could
		// always be listed.
		if n := match.Normalize(rest); word.MatchString(n) {
			bang := ""
			if not {
				bang = "!"
			}
			if p, err = match.Parse(bang + `re:^(.+\.)?` + regexp.QuoteMeta(n) + `$`); err == nil {
				p.Raw = bang + n
			}
		}
	}
	if err != nil {
		return Line{}, err
	}
	if m := p.Mistake(); m != "" {
		return Line{}, errors.New(m) // it could open every site
	}
	l := Line{Pattern: p}
	if wide(p) {
		if not {
			return Line{}, errAll
		}
		l.Warning = Wide
	}
	return l, nil
}

var (
	command = regexp.MustCompile(`(?i)^(drop|session|route|redirect|if|then|else|finally|and|or|not)\s*(\[[^\]]*\]?)?\s*:`)
	word    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	plain   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

func address(s string) bool {
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	_, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return err == nil
}

// wide reports whether a rule takes about every site, or every one of a
// large top-level domain: it has names that nobody would have listed.
func wide(p match.Pattern) bool {
	p.Negate = false
	for _, tld := range []string{"com", "org", "net"} {
		if p.Match("qzxjvk."+tld) || p.Match("www.qzxjvk."+tld) {
			return true
		}
	}
	return false
}

// Fold returns the two fields of a list as they are saved: a list that the
// older field can hold goes there. The order means nothing; comments and
// repeated lines are kept only in the newer field. lines is the whole list.
func Fold(lines []string) (domains, rules []string, err error) {
	if len(lines) > Max {
		return nil, nil, fmt.Errorf("more than %d sites", Max)
	}
	old := true
	seen := map[string]bool{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		l, err := Read(line)
		if err != nil {
			return nil, nil, fmt.Errorf("%q: %w", line, err)
		}
		if line != "" {
			rules = append(rules, line)
		}
		if l.Blank {
			old = old && line == ""
			continue
		}
		name := l.Pattern.Raw
		if name == "**" {
			name = All
		} else if l.Pattern.Kind != match.Suffix || !plain.MatchString(l.Pattern.Value) || strings.Contains(line, " #") {
			old = false
		}
		if !seen[name] {
			seen[name] = true
			domains = append(domains, name)
		}
	}
	if old {
		return domains, nil, nil
	}
	return nil, rules, nil
}

// List is a list ready for use. nil has no site.
type List struct{ set *match.Set }

// Compile compiles both fields together. Lines that are no rules are left
// out (validation refuses them at save).
func Compile(domains, rules []string) *List {
	s := &match.Set{}
	for _, line := range slices.Concat(domains, rules) {
		l, err := Read(line)
		switch {
		case err != nil || l.Blank:
		case l.Pattern.Negate:
			s.Exclude = append(s.Exclude, l.Pattern)
		default:
			s.Include = append(s.Include, l.Pattern)
		}
	}
	return &List{s}
}

// Any reports whether the list has any site: something that is not left out.
func (l *List) Any() bool { return l != nil && len(l.set.Include) > 0 }

// Covers reports whether a site (a lower case name) is in the list.
func (l *List) Covers(name string) bool {
	return l.Any() && name != "" && l.set.MatchAny(name).Matched
}
