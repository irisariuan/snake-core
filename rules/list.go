package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake/pkg/match"
	"github.com/irisariuan/snake/pkg/rulefile"
)

// LeftOutMax is how many of the lines left out ReadList tells about.
const LeftOutMax = 50

// The limits of a list from elsewhere. A rule with a pattern (*, a
// regular expression, if:) is tried on every name and holds some
// kilobytes, and a phone has little memory for its VPN: listCost is
// about 2000 of them, or fewer long ones (see cost).
const (
	listCost  = 200_000
	lineMax   = 4096 // bytes
	groupMax  = 50   // lines of one if: rule
	nameMax   = 100
	wordsMax  = 300
	sourceMax = 2048
)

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
}

// ReadList reads the text of a rule list: the router's .rules files, and
// the common formats of block lists (AdBlock, hosts, dnsmasq). Lines
// that are no rules are left out. A text that is mostly that, such as a
// web page, is refused: it must not take the place of a good list. A
// list that is returned can be saved (config.CheckList).
func ReadList(text string) (Imported, error) {
	r := listReader{got: Imported{LeftOut: []Skipped{}}, seen: map[string]bool{}, budget: listCost}
	lines := strings.Split(strings.ToValidUTF8(strings.TrimPrefix(text, "\uFEFF"), "\uFFFD"), "\n")
	for i := 0; i < len(lines); i += r.line(lines, i) {
	}
	l := &r.got.List
	l.Name, l.Description = clean(l.Name, nameMax), clean(l.Description, wordsMax)
	if u, err := url.Parse(l.Source); err != nil || len(l.Source) > sourceMax || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		l.Source = ""
	}
	switch {
	case len(r.seen) == 0:
		return r.got, errors.New("there is no rule in it")
	case r.got.LeftOutCount > len(r.seen):
		return r.got, errors.New("this does not look like a rule list: most of its lines are no rules")
	}
	return r.got, config.CheckList(*l)
}

type listReader struct {
	got    Imported
	seen   map[string]bool // the rules taken
	budget int             // see listCost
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
	if len(t) > lineMax {
		r.leave(i, t, "the line is too long")
		return 1
	}
	l := &r.got.List
	// What only policies on devices have, the router's reader does not
	// know: rules for one app, addresses without cidr: and exclusions of
	// addresses.
	if config.IsAppSite(t) {
		switch _, scoped, err := config.SplitAppSites([]string{t}); {
		case err != nil:
			r.leave(i, t, err.Error())
		case scoped[0].Tag != "":
			r.leave(i, t, "a list cannot use the tag of a policy's app")
		case !r.spend(t):
			r.leave(i, t, errPatterns)
		default:
			r.site(t)
		}
		return 1
	}
	plain := match.StripComment(t)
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
	text, n, route := t, 1, match.IsRoute(plain)
	if route || strings.ContainsAny(plain, "*?") || strings.Contains(plain, "/") || strings.Contains(plain, "re:") {
		// Before the lines of a rule are put together: that takes time too.
		if !r.spend(plain) {
			r.leave(i, t, errPatterns)
			return 1
		}
	}
	if route {
		text = match.Group(lines[i:min(len(lines), i+groupMax+1)])[0].Text
		n = strings.Count(text, "\n") + 1
		if n > groupMax || len(text) > lineMax || !r.spend(text) {
			r.leave(i, t, "the rule has no end, or is too long")
			return 1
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
		// Only the first line of a rule of many: the others may be rules.
		r.leave(i, t, e.Message)
		return 1
	}
	r.got.Converted += res.Converted
	f := res.File
	l.Name, l.Description, l.Source = or(f.Name, l.Name), or(f.Description, l.Description), or(f.Source, l.Source)
	for _, a := range f.ASNs {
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
			if _, err := match.ParseRoute(d); err != nil || len(match.Group([]string{d, "example.com"})) != 2 {
				r.leave(i, t, "the rule has no end")
				continue
			}
		}
		if p, err := config.ParsePrefix(d); err == nil {
			r.address(p)
			continue
		}
		d = strings.TrimSpace(d)
		if !route && !strings.HasPrefix(d, "#") && !lasting(d) {
			r.leave(i, t, fmt.Sprintf("%q is not a rule", d))
			continue
		}
		r.site(d)
	}
	return n
}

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

// spend takes what a rule with a pattern costs from what is left. The
// size of a regular expression is at most its length times its largest
// count ({1000}).
func (r *listReader) spend(rule string) bool {
	most := 1
	for s := rule; ; {
		_, after, ok := strings.Cut(s, "{")
		if !ok {
			break
		}
		s = after
		for _, n := range strings.Split(after[:max(0, strings.IndexByte(after, '}'))], ",") {
			if v, err := strconv.Atoi(n); err == nil {
				most = max(most, min(v, 1000))
			}
		}
	}
	r.budget -= 100 + len(rule)*most
	return r.budget >= 0
}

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
	return rulefile.Format(rulefile.File{Name: l.Name, Description: l.Description, Source: l.Source,
		Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs})
}
