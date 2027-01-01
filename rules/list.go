package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"regexp/syntax"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/irisariuan/snake-core/shared/config"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/rulefile"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// LeftOutMax is how many of the lines left out ReadList tells about.
const LeftOutMax = 50

// The limits of a list from elsewhere. A rule with a pattern (*, a
// regular expression, if:) is tried on every name and holds some
// kilobytes, and a phone has little memory for its VPN: listCost is
// about 2000 of them, or fewer long ones (see regexCost).
const (
	listCost  = 200_000
	ruleCost  = 5_000 // of one rule
	lineMax   = 4096  // bytes
	groupMax  = 50    // lines of one if: rule
	nameMax   = 100
	wordsMax  = 300
	sourceMax = 2048
	asnMax    = 100 // each one is a download, and a new set of rules
	// refusedMax: with so many patterns refused, the next ones are not
	// looked at. That takes time too.
	refusedMax = 200
)

// PhoneMax is how many rules the lists of an iPhone may have together:
// its VPN runs in a process that iOS ends when it takes more than a few
// tens of megabytes.
const PhoneMax = 20_000

// phoneMax is PhoneMax on an iPhone, and 0 (no limit) elsewhere.
var phoneMax = func() int {
	if runtime.GOOS == "ios" {
		return PhoneMax
	}
	return 0
}()

// CheckSize reports lists that are too much for this device. Each policy
// holds the rules of its lists by itself, so a list counts once for each.
func CheckSize(c *config.Config) error {
	if phoneMax == 0 {
		return nil
	}
	uses := map[string]int{}
	for _, p := range c.Policies {
		times := 1
		if sitelist.HasNamed(c.LinesInUse(p)) {
			times = 2 // its MITM tab has them too
		}
		for _, name := range p.Lists {
			uses[name] += times
		}
	}
	n := 0
	for _, l := range c.RuleLists {
		one := len(l.CIDRs) + len(l.ASNs)
		for _, d := range l.Domains {
			if !strings.HasPrefix(d, "#") {
				one += match.Size(d)
			}
		}
		n += one * max(uses[l.Name], 1)
	}
	// The lists of MITM rules too. A pattern counts for what it costs.
	mitm := map[string]int{}
	for _, l := range c.MITMLists {
		for _, line := range l.Lines {
			mitm[strings.TrimSpace(l.Name)] += 1 + sitelist.Cost(line, ruleCost)/10
		}
	}
	for _, p := range c.Policies {
		names, count := map[string]bool{}, 0 // as validation leaves them
		for _, name := range p.MITMLists {
			if name = strings.TrimSpace(name); !names[name] {
				names[name] = true
				count += mitm[name]
			}
		}
		if a := p.MITMAgreed; a != nil && p.MITMHeld { // used until the lists are
			agreed := 0
			own := map[string]bool{} // these do not count above either
			for _, line := range p.MITM {
				own[line] = true
			}
			for _, line := range a.Lines {
				if !own[line] {
					agreed += 1 + sitelist.Cost(line, ruleCost)/10
				}
			}
			count = max(count, agreed)
		}
		n += count
	}
	if n > phoneMax {
		return fmt.Errorf("the rule lists have more than %d rules together, too many for a phone (a list counts once for each policy that uses it)", phoneMax)
	}
	return nil
}

// Skipped is a line of a list that is no rule here (1-based).
type Skipped struct {
	Line  int    `json:"line"`
	Text  string `json:"text"`
	Error string `json:"error"`
}

// Imported is a rule list read from a file.
type Imported struct {
	List config.RuleList `json:"list"`
	// LeftOut are the first lines that could not be used, LeftOutCount
	// how many there are.
	LeftOut      []Skipped `json:"left_out"`
	LeftOutCount int       `json:"left_out_count"`
	// Converted lines came from another list format.
	Converted int `json:"converted"`
	// MITM is how many of its rules open sites: the policies that use the list ask the
	// person first.
	MITM int `json:"mitm,omitempty"`
}

// ReadList reads the text of a rule list: the router's .rules files, and
// the common formats of block lists (AdBlock, hosts, dnsmasq). Lines
// that are no rules are left out. A text that is mostly that, such as a
// web page, is refused: it must not take the place of a good list. A
// list that is returned can be saved (config.CheckList).
func ReadList(text string) (Imported, error) {
	r := listReader{got: Imported{LeftOut: []Skipped{}}, seen: map[string]bool{}, budget: listCost}
	// Spaces of other kinds: rules are read without them, and match.Patterns
	// knows only these.
	text = strings.Map(func(c rune) rune {
		if c != '\n' && c != '\t' && unicode.IsSpace(c) {
			return ' '
		}
		return c
	}, strings.ToValidUTF8(strings.TrimPrefix(text, "\uFEFF"), "\uFFFD"))
	lines := strings.Split(text, "\n")
	if config.IsHiss(lines) {
		return readHiss(lines)
	}
	for i := 0; i < len(lines); {
		i += r.line(lines, i)
		if phoneMax > 0 && len(r.seen)+r.more > phoneMax {
			return Imported{LeftOut: []Skipped{}}, fmt.Errorf("the list has more than %d rules, too many for a phone", phoneMax)
		}
	}
	l := &r.got.List
	l.Name, l.Description = clean(l.Name, nameMax), clean(l.Description, wordsMax)
	if u, err := url.Parse(l.Source); err != nil || len(l.Source) > sourceMax || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		l.Source = ""
	}
	switch {
	case r.patterns > len(r.seen):
		return r.got, errors.New(errPatterns)
	case len(r.seen) == 0:
		return r.got, errors.New("there is no rule in it")
	case r.got.LeftOutCount > len(r.seen):
		return r.got, errors.New("this does not look like a rule list: most of its lines are no rules")
	}
	return r.got, config.CheckList(*l)
}

// readHiss is ReadList for a list in version 2. All of it counts or nothing: a
// line that is left out could be what makes another one safe.
func readHiss(lines []string) (Imported, error) {
	none := Imported{LeftOut: []Skipped{}}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	rules := 0
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t\r")
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			rules++
		}
	}
	switch {
	case rules < 2: // the first says that it is version 2
		return none, errors.New("there is no rule in it")
	case phoneMax > 0 && rules > phoneMax:
		return none, fmt.Errorf("the list has more than %d rules, too many for a phone", phoneMax)
	}
	got := none
	got.List.Domains = lines
	if err := config.CheckList(got.List); err != nil {
		return none, err
	}
	d, _ := ruleset.CompileHiss(strings.Join(lines, "\n"), nil)
	if len(d.Extensions()) > 0 || config.IsNewer(strings.Join(lines, "\n")) && len(config.TabExtensions(lines)) > 0 {
		return none, errors.New(rulefile.ErrExtension)
	}
	if slices.ContainsFunc(d.Set().Rules, func(r *hiss.Rule) bool { return r.Does("redirect") != nil }) {
		return none, errors.New(rulefile.ErrRedirect)
	}
	if text := strings.Join(lines, "\n"); config.IsNewer(text) {
		tab, _ := interception.Compile(text, nil)
		for _, r := range tab.Set().Rules {
			if !r.Out {
				got.MITM++
			}
		}
	}
	return got, nil
}

type listReader struct {
	got    Imported
	seen   map[string]bool // the rules taken
	more   int             // how much more they count for (match.Size)
	budget int             // see listCost
	// patterns counts the rules left out for what they cost.
	patterns int
	closes   []int // see closing
	star     match.CommentStar
}

func (r *listReader) leave(i int, text, why string) {
	r.got.LeftOutCount++
	if len(r.got.LeftOut) < LeftOutMax {
		r.got.LeftOut = append(r.got.LeftOut, Skipped{Line: i + 1, Text: short(text), Error: short(why)})
	}
}

// line reads the rule that starts at lines[i] and returns how many lines
// it has.
func (r *listReader) line(lines []string, i int) int {
	t := strings.TrimSpace(lines[i])
	if t == "" {
		return 1
	}
	if r.star.Is(t) {
		r.leave(i, t, match.ErrStars)
		return 1
	}
	// refused is how many lines go with a rule that is left out: of an if:
	// rule only the first, as the others may be rules. The names in a
	// drop: rule would then be routed, so all of it goes.
	refused, ends := 1, true
	if blocksOver(t) {
		refused, ends = r.dropLines(lines, i)
	}
	if len(t) > lineMax {
		r.leave(i, t, "the line is too long")
		return refused
	}
	l := &r.got.List
	if at, err := config.AppSiteRule(t); match.IsRedirect(t) || config.IsAppSite(t) && err == nil && match.IsRedirect(t[at:]) {
		r.leave(i, t, rulefile.ErrRedirect)
		return refused
	}
	if match.IsExtension(t) {
		r.leave(i, t, rulefile.ErrExtension)
		return refused
	}
	// What only policies on devices have, the router's reader does not
	// know: rules for one app, addresses without cidr: and exclusions of
	// addresses.
	if config.IsAppSite(t) {
		at, _ := config.AppSiteRule(t)
		if !r.spendMore(func() int { return cost(t) }, func() int { return parts(t[max(at, 0):]) }) {
			r.leave(i, t, errPatterns)
			return refused
		}
		switch _, scoped, err := config.SplitAppSites([]string{t}); {
		case err != nil:
			r.leave(i, t, err.Error())
			return refused
		case scoped[0].Tag != "":
			r.leave(i, t, "a list cannot use the tag of a policy's app")
		default:
			if p, err := match.Parse(scoped[0].Domain); err == nil && p.Mistake() != "" {
				r.leave(i, t, p.Mistake())
				return refused
			}
			r.site(t)
		}
		return refused
	}
	plain := match.StripComment(t)
	route := match.IsRoute(plain) || match.IsDropExpr(plain) // of parts, maybe over lines
	expr, isRegex := regex(plain)
	if _, twice := bare(plain); twice && (isRegex || !strings.HasPrefix(plain, "!")) {
		// Before its regular expression is compiled.
		r.leave(i, t, "only one of !, drop: and session: can stand in front of a rule")
		return refused
	}
	drop := match.IsDropExpr(plain)
	if strings.HasPrefix(plain, "!") && (drop || blocksOver(t)) {
		// To the router's reader it is a comment of an AdBlock list.
		r.leave(i, t, "! and drop: cannot be combined; write !name to exempt a name from drop rules")
		return refused
	}
	if !route && !isRegex && blocksOver(t) {
		r.leave(i, t, "several names need or:, as in drop:or:(a.com, b.com)")
		return refused
	}
	if !route && !isRegex {
		if why := noRule(plain); why != "" {
			r.leave(i, t, why)
			return refused
		}
	}
	if _, ok, err := config.ExcludedAddress(plain); ok && err == nil {
		r.site(plain)
		return 1
	}
	if p, err := config.ParsePrefix(plain); err == nil {
		r.address(p)
		return 1
	}
	if a, _, ok := strings.Cut(strings.TrimPrefix(plain, "!"), "/"); ok {
		if _, err := netip.ParseAddr(strings.TrimSpace(a)); err == nil {
			r.leave(i, t, fmt.Sprintf("%q is not an address or address range", plain))
			return 1
		}
	}
	// From here on only what was looked at, without the comment.
	text, n := t, 1
	if plain != "" && plain[0] != '@' {
		text = plain
	}
	if isRegex || route {
		// Before the rule is compiled, and before the lines of an if:
		// rule are put together: that takes time and memory too.
		if !r.spend(func() int { return 100 + regexCost(expr) }) {
			r.leave(i, t, errPatterns)
			return refused
		}
	}
	if route {
		if !drop {
			text = match.Group(lines[i:min(len(lines), i+groupMax+1)])[0].Text
		} else if ends && refused <= groupMax {
			text = strings.Join(lines[i:i+refused], "\n")
		}
		n = strings.Count(text, "\n") + 1
		switch {
		case !ends:
			r.leave(i, t, "the rule has no end")
			return refused
		case drop && (refused > groupMax || len(text) > lineMax):
			r.leave(i, t, fmt.Sprintf("a drop: rule in a list has at most %d lines and %d characters: write several rules", groupMax, lineMax))
			return refused
		case n > groupMax || len(text) > lineMax:
			r.leave(i, t, "the rule has no end, or is too long")
			return 1
		}
		if !r.spendMore(func() int { return cost(text) }, func() int { return parts(text) }) {
			r.leave(i, t, errPatterns)
			return refused
		}
	}
	res := rulefile.Parse(text, true)
	if len(res.Errors) > 0 && n > 1 && strings.HasSuffix(plain, ";") {
		// A rule of one line that ends in ";" took in the next rule.
		if one := rulefile.Parse(t, true); len(one.Errors) == 0 {
			res, n = one, 1
		}
	}
	for _, e := range append(res.Errors, res.Warnings...) {
		r.leave(i, t, e.Message)
		return refused
	}
	r.got.Converted += res.Converted
	f := res.File
	l.Name, l.Description, l.Source = or(f.Name, l.Name), or(f.Description, l.Description), or(f.Source, l.Source)
	for _, a := range f.ASNs {
		if len(l.ASNs) == asnMax {
			r.leave(i, t, fmt.Sprintf("the list has more than %d networks (asn:)", asnMax))
			continue
		}
		if k := "asn:" + strconv.Itoa(a); !r.seen[k] {
			r.seen[k] = true
			l.ASNs = append(l.ASNs, a)
		}
	}
	for _, c := range f.CIDRs {
		p, err := config.ParsePrefix(c)
		if err != nil {
			r.leave(i, t, err.Error())
			continue
		}
		r.address(p)
	}
	for _, d := range f.Domains {
		if len(d) > lineMax { // some letters are longer in lower case
			r.leave(i, t, "the line is too long")
			continue
		}
		if route {
			// A rule that ends in ";" would take the next one in.
			d = strings.TrimRight(d, "; \t\r\n")
			if _, errs := match.Compile([]string{d}); len(errs) > 0 || len(match.Group([]string{d, "example.com"})) != 2 {
				r.leave(i, t, "the rule has no end")
				continue
			}
		}
		if p, err := config.ParsePrefix(d); err == nil {
			r.address(p)
			continue
		}
		d = strings.TrimSpace(d)
		if _, re := regex(d); re && !isRegex && !route {
			// Its cost was not counted.
			r.leave(i, t, "a regular expression stands in a line of its own")
			continue
		}
		if !route && !strings.HasPrefix(d, "#") && !lasting(d) {
			r.leave(i, t, fmt.Sprintf("%q is not a rule", d))
			continue
		}
		if !route && !strings.HasPrefix(d, "#") {
			c := 0
			switch p, _ := match.Parse(d); p.Kind {
			case match.Glob:
				c = 100 + len(d)
			case match.Keyword:
				c = 10
			case match.Expression: // several names in parentheses
				for _, a := range p.Alternatives() {
					if c += 10; a.Kind == match.Glob {
						c += 100 + len(a.Value)
					}
				}
			}
			if !r.spend(func() int { return c }) {
				r.leave(i, t, errPatterns)
				continue
			}
		}
		r.site(d)
	}
	return n
}

// blocksOver reports whether a line starts a drop: rule, also a wrong one,
// that goes on over the next lines.
func blocksOver(t string) bool {
	if at, err := config.AppSiteRule(t); err == nil {
		t = strings.TrimSpace(t[at:])
	}
	return match.OpensDrop(t)
}

// dropMax is how many lines a wrong drop: rule can have, so that one that
// is not closed does not take the whole list with it.
const dropMax = 1000

// dropLines counts the lines of the drop: rule that starts at lines[i],
// and whether its parentheses are closed. When they are not, it goes on to
// an empty line or the next line that can only start a rule.
func (r *listReader) dropLines(lines []string, i int) (n int, ends bool) {
	if r.closes == nil {
		r.closes = closing(lines)
	}
	if n := r.closes[i] - i + 1; n > 0 && n <= dropMax {
		return n, true
	}
	n = 1
	for i+n < len(lines) {
		l := strings.ToLower(match.StripComment(lines[i+n]))
		if l == "" || match.StartsDrop(l) || slices.ContainsFunc(ruleStarts, func(w string) bool { return strings.HasPrefix(l, w) }) {
			break
		}
		n++
	}
	return n, false
}

// closing is, for each line, the line on which the parentheses it opens
// are closed (-1: none). All are found in one pass, from the end.
func closing(lines []string) []int {
	depth := make([]int, len(lines)+1) // before each line
	for i, l := range lines {
		depth[i+1] = depth[i] + match.Parens(l)
	}
	out := make([]int, len(lines))
	var ends []int // lines below, nearest last, each less deep than those before it
	for i := len(lines) - 1; i >= 0; i-- {
		for len(ends) > 0 && depth[ends[len(ends)-1]+1] >= depth[i+1] {
			ends = ends[:len(ends)-1]
		}
		ends = append(ends, i)
		out[i] = -1
		// The nearest line after which it is as deep as before line i.
		k, _ := slices.BinarySearchFunc(ends, depth[i], func(j, d int) int {
			if depth[j+1] <= d {
				return -1
			}
			return 1
		})
		if k > 0 {
			out[i] = ends[k-1]
		}
	}
	return out
}

// ruleStarts are beginnings of a line that no expression has inside.
var ruleStarts = []string{"drop:", "drop[", "!", "session:", "session[", "route:", "route[", "if:", "app:", "app[", "@"}

// lasting reports whether a rule is the same the next time it is read,
// and no part of another format that only looks like a pattern
// (||ads*.example.com/banner).
func lasting(d string) bool {
	if match.Normalize(d) != d {
		return false
	}
	p, err := match.Parse(d)
	return err == nil && (p.Kind != match.Glob || !strings.ContainsFunc(p.Value, func(c rune) bool {
		return c < 0x80 && !strings.ContainsRune("*?.-_", c) && !unicode.IsLetter(c) && !unicode.IsDigit(c) || unicode.IsSpace(c)
	}))
}

const errPatterns = "the list has too many rules with patterns (*, regular expressions, if:)"

// site takes a line of site rules or a comment.
func (r *listReader) site(d string) {
	if !strings.HasPrefix(d, "#") {
		if r.seen[d] {
			return
		}
		r.seen[d] = true
		r.more += match.Size(d) - 1
	}
	r.got.List.Domains = append(r.got.List.Domains, d)
}

func (r *listReader) address(p netip.Prefix) {
	s := p.String()
	if p.IsSingleIP() {
		s = p.Addr().String()
	}
	if !r.seen[s] {
		r.seen[s] = true
		r.got.List.CIDRs = append(r.got.List.CIDRs, s)
	}
}

// spend takes what a rule with a pattern costs from what is left. A rule
// that does not fit takes nothing.
func (r *listReader) spend(cost func() int) bool {
	return r.spendMore(cost, func() int { return 0 })
}

// spendMore is spend for a rule that also has parts which count for the
// list, but not towards the most that one rule can cost.
func (r *listReader) spendMore(cost, parts func() int) bool {
	if r.patterns < refusedMax {
		if c := cost(); c <= ruleCost && c <= r.budget {
			if c += parts(); c <= r.budget {
				r.budget -= c
				return true
			}
		}
	}
	r.patterns++
	return false
}

// noRule says why a line is no rule, where the router's reader would
// take it for another one, or for a comment.
func noRule(plain string) string {
	if strings.HasPrefix(plain, "@") {
		return ""
	}
	if a, _, ok := strings.Cut(address(plain), "%"); ok {
		if _, err := netip.ParseAddr(a); err == nil {
			// An address of one network card (fe80::1%en0) is often the
			// router's; without the card it would mean another.
			return "an address in a rule has no %"
		}
	}
	if m := dnsmasqRe.FindStringSubmatch(plain); m != nil {
		// Each is read as a rule of its own (rulefile.Parse), so none
		// may be more than a name.
		for _, name := range strings.Split(m[1], "/") {
			if name = strings.TrimSpace(name); name != "" && name != "#" && !nameRe.MatchString(name) {
				return fmt.Sprintf("%q is not a name", short(name))
			}
		}
	}
	if in := inner(plain); in != strings.TrimPrefix(plain, "!") {
		if _, err := config.ParsePrefix(in); err == nil {
			return "blocking an address is written drop:cidr:" + in
		}
	}
	if s, ok := strings.CutPrefix(plain, "!"); ok && s != "" && !strings.ContainsAny(s, " \t") {
		c := s[0] | 0x20
		if _, _, err := config.ExcludedAddress(plain); err != nil {
			return err.Error()
		}
		if _, ok, _ := config.ExcludedAddress(plain); !ok && (c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			// "! Title: x" is an AdBlock comment, "!asn:5" is meant.
			if _, err := match.Parse(plain); err != nil {
				return err.Error()
			}
		}
	}
	return ""
}

var (
	// dnsmasqRe is a line of dnsmasq's settings, as rulefile.Parse sees
	// it, nameRe what may stand for a name there.
	dnsmasqRe = regexp.MustCompile(`(?i)^(?:server|ipset|nftset|address|local)=/(.+)/`)
	nameRe    = regexp.MustCompile(`^[.=]?[a-zA-Z0-9_*?.-]+$`)
)

// address is what stands where a rule has its address.
func address(plain string) string {
	s := inner(plain)
	for _, k := range []string{"cidr:", "ip:"} {
		if len(s) > len(k) && strings.EqualFold(s[:len(k)], k) {
			s = strings.TrimSpace(s[len(k):])
			break
		}
	}
	s, _, _ = strings.Cut(s, " ")
	return s
}

// inner returns a site rule without !, drop: or session: in front.
func inner(rule string) string {
	s, _ := bare(rule)
	return s
}

// bare returns a site rule without all of the !, drop: and session: in
// front, and whether that is more than a rule can have: one of them.
func bare(rule string) (string, bool) {
	s, n := strings.TrimSpace(rule), 0
	for {
		next, ok := strings.CutPrefix(s, "!")
		for _, word := range []string{"drop", "session"} {
			if ok || len(s) <= len(word) || !strings.EqualFold(s[:len(word)], word) {
				continue
			}
			rest := s[len(word):]
			if k := strings.Index(rest, "]:"); rest[0] == '[' && k > 0 {
				next, ok = rest[k+2:], true
			} else if rest[0] == ':' {
				next, ok = rest[1:], true
			}
		}
		if !ok {
			return s, n > 1
		}
		s, n = strings.TrimSpace(next), n+1
	}
}

// regex returns the regular expression of a site rule that is one.
func regex(rule string) (string, bool) {
	s := inner(rule)
	if len(s) > 2 && s[0] == '/' && s[len(s)-1] == '/' {
		return s[1 : len(s)-1], true
	}
	return strings.CutPrefix(s, "re:")
}

// regexCost is about how many steps a compiled regular expression has.
func regexCost(expr string) int {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return 0 // refused without being compiled
	}
	var walk func(re *syntax.Regexp) int
	walk = func(re *syntax.Regexp) int {
		n := 1
		switch re.Op {
		case syntax.OpLiteral:
			n = len(re.Rune)
		case syntax.OpCharClass:
			n = 1 + len(re.Rune)/8
		}
		for _, s := range re.Sub {
			n = min(n+walk(s), ruleCost+1)
		}
		if re.Op == syntax.OpRepeat {
			n *= max(re.Min, re.Max, 1)
		}
		return min(n, ruleCost+1)
	}
	return walk(re)
}

// cost is what a rule made of parts (if:, app:) costs at most: as if all
// its counts ({10}) were inside each other.
func cost(rule string) int {
	c := 100 + len(rule) + 100*strings.Count(rule, `\p`) + 100*strings.Count(rule, `\P`)
	for s := rule; c <= ruleCost; {
		_, after, ok := strings.Cut(s, "{")
		if !ok {
			break
		}
		s = after
		most := 1
		for _, n := range strings.Split(after[:max(0, strings.IndexByte(after, '}'))], ",") {
			if v, err := strconv.Atoi(n); err == nil {
				most = max(most, min(v, 1000))
			}
		}
		c *= most
	}
	return c
}

// parts is what the patterns in a rule's expression cost, but for the first:
// cost has counted that.
func parts(rule string) int { return 100 * max(0, match.Patterns(rule)-1) }

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func short(s string) string {
	if len(s) > 200 {
		return strings.ToValidUTF8(s[:200], "") + "…"
	}
	return s
}

// clean takes what does not show, such as control characters, out of a
// name.
func clean(s string, most int) string {
	out := []rune{}
	for _, c := range s {
		if len(out) == most {
			break
		}
		if unicode.IsGraphic(c) && c != unicode.ReplacementChar {
			out = append(out, c)
		}
	}
	return strings.TrimSpace(string(out))
}

// ListText is a rule list as the text of a .rules file, which the router
// reads as well.
func ListText(l config.RuleList) string {
	if config.IsHiss(l.Domains) { // it begins with the line that says so
		return strings.TrimSuffix(strings.Join(l.Domains, "\n"), "\n") + "\n"
	}
	return rulefile.Format(rulefile.File{Name: l.Name, Description: l.Description, Source: l.Source,
		Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs})
}
