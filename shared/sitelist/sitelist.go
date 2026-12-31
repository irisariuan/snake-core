// Package sitelist is the list of the sites whose HTTPS is intercepted: the
// lines of the rule format (package match) that say which names a site has.
// The client core and the router keep and read the list the same way.
//
// A line is any rule for names: example.com with its subdomains,
// =example.com, *.example.com, ~word, (a.example|b.example), a regular expression, and ! in front
// to leave out what the rule matches, whatever else is listed. "*" is every site
// that the policy's own rules name, "**" every site there is. What else that format has makes no sense here and is
// refused: rules that redirect or remember, and addresses, as a site is
// opened by its name.
//
// A command in front says what is done with the site's traffic:
// drop:example.com/ads, replace:example.com;text:a;to:b. See Action.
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
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
)

// All is the line for every site that the policy's own rules name; in the older
// field of a list (Fold), and where there is no policy, for every site.
const All = "*"

// Max is how many lines a list may have.
const Max = 10000

// maxPatterns is how many of them may be more than a name: those are tried
// one by one on every connection.
const maxPatterns = 1000

// What is wrong with a line.
var (
	errAll     = errors.New("this leaves out every site")
	errAction  = errors.New("rules that redirect, remember or depend on other sites go in a policy: here go sites, and drop:, record:, replace:, remove:, append:, header:, rewrite:, slow:, extension: and fake:")
	errAddress = errors.New("sites are opened by their names: write a name here, not an address or a network number")
	errApp     = errors.New("this list counts for every app: write only the site")
	errNoName  = errors.New("write a name behind the *, as in *.example.com")
	errNever   = errors.New("this matches no site: a name has only letters, digits, dots and hyphens")
)

// Wide is the warning for a rule that takes very many sites.
const Wide = "this opens very many sites, also those of banks and mail: leave some out with ! in front, such as !bank.example"

// oneWord is the warning for a wildcard without a dot, such as *bank*.
const oneWord = "this matches only names without a dot: write ~ and a word for every name that contains it"

// Line is a line as it was read.
type Line struct {
	Pattern match.Pattern
	// Blank: an empty line or a comment.
	Blank bool
	// Named: "*", every site that the policy's own rules name (CompileFor).
	// Pattern is every site.
	Named bool
	// Warning: the line works, but maybe not as meant.
	Warning string
	// Action is what the line does with the traffic; nil: it only says
	// whether the site is opened.
	Action *Action
}

var appLine = regexp.MustCompile(`(?i)^!?\s*app\s*[:\[]`)

// Read reads a line.
func Read(line string) (Line, error) {
	t, ok, err := cut(line)
	if err != nil {
		return Line{}, err
	}
	if !ok {
		return readSite(line)
	}
	return t.read()
}

// readSite reads a line that is only a site.
func readSite(line string) (Line, error) {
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
		if rest == All {
			return Line{Pattern: p, Named: true}, err
		}
		return Line{Pattern: p, Warning: Wide}, err
	case appLine.MatchString(s):
		return Line{}, errApp
	case strings.HasPrefix(lo, "asn:") || strings.HasPrefix(lo, "cidr:") || strings.HasPrefix(lo, "ip:") || address(rest):
		return Line{}, errAddress
	case match.IsRoute(rest) || match.IsDropExpr(rest) || match.IsRedirect(rest) || match.IsExtension(rest) || command.MatchString(rest):
		return Line{}, errAction
	}
	site, path := splitPath(rest)
	if strings.HasPrefix(site, "!") {
		return Line{}, errNotFirst
	}
	if cutGroup(site) {
		return Line{}, errGroupPath
	}
	if strings.Contains(site, "*.") && strings.Trim(site, "*.") == "" {
		return Line{}, errNoName // the parser reads **. as every site
	}
	colon := !written.MatchString(rest) && strings.Contains(site, ":")
	if colon && !portRe.MatchString(site) {
		return Line{}, errColon // the parser would leave it out
	}
	p, err := match.Parse(s)
	if lo := strings.TrimSuffix(strings.ToLower(rest), "."); err != nil && oneLabel.MatchString(lo) {
		// A name of one word, such as nas, with what is below it: it can be
		// left out; elsewhere it is rather a line that is not finished. The
		// text itself has to be one: Normalize also leaves a word of a
		// mistake such as domain:example.com.
		if !not {
			return Line{}, errWord
		}
		p, err = name(lo, not), nil
	}
	if err != nil {
		return Line{}, err
	}
	if m := p.Mistake(); m != "" {
		return Line{}, errors.New(m) // it could open every site
	}
	for _, a := range p.Alternatives() {
		switch bad := false; a.Kind {
		case match.Keyword, match.Glob:
			bad = notName.MatchString(strings.NewReplacer("*", "", "?", "").Replace(a.Value)) || a.Kind == match.Keyword && strings.ContainsAny(a.Value, "*?")
			fallthrough
		case match.Regex:
			if bad || strings.ContainsAny(a.Value, " \t") || a.Kind == match.Regex && neverMatches(a.Value) {
				return Line{}, errNever // above all, nothing would be left out
			}
		default:
			if address(a.Value) {
				return Line{}, errAddress
			}
		}
	}
	l := Line{Pattern: p}
	if colon {
		l.Warning = noPort
	}
	if path != "" && path != "/" {
		l.Warning = onlyPath
	}
	if slices.ContainsFunc(p.Alternatives(), func(a match.Pattern) bool {
		return a.Kind == match.Glob && !strings.Contains(a.Value, ".") && !strings.Contains(a.Value, "**")
	}) {
		l.Warning = oneWord
	}
	switch n := wide(p); {
	case !not && n > 0:
		l.Warning = Wide
	case not && n == len(unlikely):
		return Line{}, errAll
	}
	return l, nil
}

var (
	// written: a pattern that says itself where a name begins and ends.
	written  = regexp.MustCompile(`^(re:|/|\|\|)`)
	command  = regexp.MustCompile(`(?i)^(drop|session|route|redirect|if|then|else|finally|and|or|not)\s*(\[[^\]]*\]?)?\s*:`)
	notName  = regexp.MustCompile(`[^a-z0-9._-]`)
	oneLabel = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$`)
	plain    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

// neverMatches: the regular expression has a character that no name has, such
// as the / of a path, where nothing can stand in for it.
func neverMatches(expr string) bool {
	re, err := syntax.Parse(expr, syntax.Perl)
	return err == nil && never(re)
}

func never(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpNoMatch:
		return true
	case syntax.OpLiteral:
		return strings.ContainsAny(string(re.Rune), "/:")
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			for c := re.Rune[i]; c <= re.Rune[i+1]; c++ {
				if c != '/' && c != ':' {
					return false
				}
			}
		}
		return true
	case syntax.OpConcat:
		return slices.ContainsFunc(re.Sub, never)
	case syntax.OpAlternate:
		return !slices.ContainsFunc(re.Sub, func(r *syntax.Regexp) bool { return !never(r) })
	case syntax.OpCapture, syntax.OpPlus:
		return never(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min > 0 && never(re.Sub[0])
	}
	return false
}

func address(s string) bool {
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	_, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return err == nil
}

// name is the rule for a name and what is below it.
func name(d string, not bool) match.Pattern {
	p := match.Pattern{Raw: d, Kind: match.Suffix, Value: d, Negate: not}
	if not {
		p.Raw = "!" + d
	}
	return p
}

// unlikely are names that nobody would have listed, some of them below large
// top-level domains.
var unlikely = []string{"qzxjvk.com", "www.qzxjvk.org", "qzxjvk.net", "a.b.qzxjvk", "qzxjvk"}

// wide is how many of the unlikely names a rule has.
func wide(p match.Pattern) (n int) {
	p.Negate = false
	for _, u := range unlikely {
		if p.Match(u) {
			n++
		}
	}
	return n
}

// Limits reads the lines of one list and refuses those that are too many.
type Limits struct{ patterns, actions int }

// Read is the package's Read for the next line of the list.
func (n *Limits) Read(line string) (Line, error) {
	if p, _, _ := Cut(line); p.Verb != "" {
		if n.actions++; n.actions > maxActions {
			return Line{}, fmt.Errorf("more than %d rules that do something with the traffic", maxActions)
		}
	}
	l, err := Read(line)
	if err != nil || l.Blank || l.Action != nil {
		return l, err
	}
	for _, p := range l.Pattern.Alternatives() {
		switch p.Kind {
		case match.Suffix, match.Exact, match.Subdomains:
		default:
			if n.patterns++; n.patterns > maxPatterns {
				return Line{}, fmt.Errorf("more than %d rules with a pattern", maxPatterns)
			}
		}
	}
	return l, nil
}

// Add counts another list of the same policy. Each has been read.
func (n *Limits) Add(o Limits) error {
	n.patterns, n.actions = n.patterns+o.patterns, n.actions+o.actions
	switch {
	case n.actions > maxActions:
		return fmt.Errorf("more than %d rules that do something with the traffic", maxActions)
	case n.patterns > maxPatterns:
		return fmt.Errorf("more than %d rules with a pattern", maxPatterns)
	}
	return nil
}

// Cost is about how many steps the patterns of a line have at most, once they
// are compiled: as if all counts ({10}) in one were inside each other. It is
// told from the text, without reading or compiling the patterns. 0: the line
// is only a name or a comment. It stops above most.
func Cost(line string, most int) int {
	if strings.HasPrefix(strings.TrimSpace(line), "#") {
		return 0
	}
	p, _, err := Cut(line)
	if p.Verb == "" {
		site := match.StripComment(line)
		if !strings.ContainsAny(site, `*?~/:;[]({|\+$^"'`) {
			return 0
		}
		return patternCost(site, most)
	}
	if err != nil {
		return 0 // refused without a look at the rest
	}
	c := patternCost(p.Where.in(line), most)
	// Of the rest only a text to look for is a pattern.
	if slices.ContainsFunc(p.Params, func(o Param) bool { return o.Name == "regex" }) {
		c += patternCost(p.Text.in(line), most)
	}
	return min(c, most+1)
}

var (
	countRe = regexp.MustCompile(`\{(\d{0,4})(?:,(\d{0,4}))?\}`)
	// rangeRe finds what stands for very many characters: a range that goes
	// beyond ASCII, a class such as \pL.
	rangeRe = regexp.MustCompile(`-[^\x00-\x7f]|-\\[xpP0-9]|\\[pP]|\[\^`)
)

const rangeCost = 1000

// plainCost is that of one name of a group without a pattern.
const plainCost = 20

func patternCost(expr string, most int) int {
	c := 100 + len(expr)
	if n := match.Names(expr); n > 1 && !written.MatchString(strings.TrimPrefix(expr, "!")) {
		// Of the site alone: the path is compared once.
		site := expr
		if i := strings.IndexByte(strings.Replace(site, "://", "...", 1), '/'); i > 0 {
			site = site[:i]
		}
		if strings.ContainsAny(site, "*?~") {
			c = (100+len(site))*n + len(expr) - len(site)
		} else {
			c += plainCost * n // names, each found without a search
		}
	}
	if c > most {
		return most + 1
	}
	if c += rangeCost * len(rangeRe.FindAllStringIndex(expr, most/rangeCost+1)); c > most {
		return most + 1
	}
	for _, m := range countRe.FindAllStringSubmatch(expr, -1) {
		times := 1
		for _, n := range m[1:] {
			v, _ := strconv.Atoi(n)
			times = max(times, min(v, 1000))
		}
		if c *= times; c > most {
			return most + 1
		}
	}
	return c
}

// Fold returns the two fields of a list as they are saved: a list that the
// older field can hold goes there. The order means nothing; comments and
// repeated lines are kept only in the newer field. lines is the whole list.
func Fold(lines []string) (domains, rules []string, err error) {
	if len(lines) > Max {
		return nil, nil, fmt.Errorf("more than %d sites", Max)
	}
	old := true
	var n Limits
	seen := map[string]bool{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		l, err := n.Read(line)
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
		if l.Action != nil {
			old = false
			continue
		}
		text := l.Pattern.Raw
		if text == "**" {
			text = All
		} else if l.Pattern.Kind != match.Suffix || !plain.MatchString(l.Pattern.Value) || strings.Contains(line, " #") {
			old = false
		}
		if !seen[text] {
			seen[text] = true
			domains = append(domains, text)
		}
	}
	if old {
		return domains, nil, nil
	}
	return nil, rules, nil
}

// List is a list ready for use. nil has no site.
type List struct {
	set *match.Set
	// named are the sites that "*" stands for; nil: it is not in the list.
	named *match.Set
	// Actions are what its lines do with the traffic, in their order.
	Actions []Action
	// shut: it cannot be told what it leaves out.
	shut bool
}

// Compile compiles both fields together. domains are names with what is below
// them, "*" and "!name", as they always were. Lines of rules that cannot be
// read are left out (validation refuses them at save), but when one of them
// says what to leave out, the list has no site at all.
// A line "*" opens nothing here: it needs the policy's rules (CompileFor), or
// Everywhere.
func Compile(domains, rules []string) *List {
	s, out := &match.Set{}, &List{}
	add := func(p match.Pattern) {
		if p.Negate {
			s.Exclude = append(s.Exclude, p)
		} else {
			s.Include = append(s.Include, p)
		}
	}
	for _, d := range domains {
		if d == All {
			l, _ := Read(All)
			add(l.Pattern)
		} else if n, not := strings.CutPrefix(d, "!"); n != "" {
			add(name(n, not))
		}
	}
	for i, line := range rules {
		l, err := Read(line)
		switch {
		case err != nil && Excludes(line):
			return &List{set: &match.Set{}, shut: true}
		case err != nil || l.Blank:
			continue
		}
		if !l.Named && (l.Action == nil || !l.Action.Global) {
			add(l.Pattern)
		}
		if l.Action != nil {
			for _, r := range l.Action.Rules {
				r.Index = i + 1
			}
			out.Actions = append(out.Actions, *l.Action)
		}
	}
	out.set = s
	return out
}

// Excludes reports whether a line, maybe a wrong one, says what to leave out.
func Excludes(line string) bool {
	line = strings.TrimSpace(line)
	p, _, _ := Cut(line)
	site, _ := splitPath(strings.TrimPrefix(strings.TrimSpace(p.Where.in(line)), "="))
	return p.Not || strings.HasPrefix(line, "!") || strings.HasPrefix(site, "!")
}

// Says reports whether any of the lines says something: not only comments.
func Says(lines []string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return match.StripComment(l) != "" })
}

// Any reports whether the list has any site: something that is not left out.
func (l *List) Any() bool {
	return l != nil && (len(l.set.Include) > 0 || l.named != nil && len(l.named.Include) > 0)
}

// Covers reports whether a site (a lower case name) is in the list.
func (l *List) Covers(site string) bool { return l.Match(site).Matched }

// Excludes reports whether the list leaves a site out, whatever else says
// that it is opened.
func (l *List) Excludes(site string) bool { return l != nil && (l.shut || l.set.Excludes(site)) }

// Match is Covers with the rule that says so.
func (l *List) Match(site string) match.Result {
	if !l.Any() || site == "" {
		return match.Result{}
	}
	r := l.set.MatchAny(site)
	if !r.Matched && r.Excluded == "" && l.named != nil {
		if r := l.named.MatchAny(site); r.Matched {
			return match.Result{Matched: true, Name: site, Rule: All}
		}
	}
	return r
}
