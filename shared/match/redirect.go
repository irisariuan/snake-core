package match

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// Redirect rules:
//
//	redirect:old.example.com;to:new.example.com
//	redirect:203.0.113.7;to:192.0.2.10
//
// A connection to what stands after redirect: is made to what stands after
// to: instead. In front of ;to: is a domain rule (example.com with its
// subdomains, =example.com, *.example.com, ~word, /regex/), an address or an
// address range; behind it one name or one address. The program does not
// notice: it still asks for the name it was given. Over HTTPS the new server
// needs a certificate for that name, or interception opens the site (package
// mitm): then the server is asked under its own name.
//
// The policy with the rule carries the connection, and looks the new name up
// as it does its other names. Exclusions (!) and drop: rules come first; a
// redirect comes before session:, if:, route: and include rules. Only the
// name the program asked for counts, not what it is an alias of. Where a
// redirect leads is not looked at again, so a;to:b with b;to:a swaps the two.
//
//	redirect[mode=browser]:old.example.com;to:new.example.com
//
// sent the browser there instead, until interception could answer for a site
// itself (package sitelist, fake:). Settings with such a rule still load, and
// it blocks: whoever wrote it did not want the old site to be reached.
// mode=connect is the default, as above.

// BrowserGone is what an editor says about a rule with mode=browser.
const BrowserGone = "the browser mode is gone, and this line now blocks the site: delete it, or answer for the site with a fake: line under MITM"

// RedirectPrefix marks a rule that leads connections elsewhere.
const RedirectPrefix = "redirect:"

var (
	redirectRe = regexp.MustCompile(`(?i)^redirect\s*[:\[]`)
	toRe       = regexp.MustCompile(`(?i);\s*to\s*:`)
)

// cutTo is where the ;to: of a redirect: rule starts and ends (-1: it has
// none). A regular expression in front and a comment behind may have ;to:
// too: it is the first one behind a whole /regex/, else the last one that is
// not in the comment behind another.
func cutTo(s string) (start, end int) {
	all := toRe.FindAllStringIndex(s, -1)
	head := strings.IndexByte(s, ':') + 1
	for _, loc := range all {
		if loc[0] < head {
			continue
		}
		from := strings.TrimSpace(s[head:loc[0]])
		if strings.HasPrefix(from, "/") {
			if len(from) > 2 && strings.HasSuffix(from, "/") {
				if _, err := regexp.Compile(from[1 : len(from)-1]); err == nil {
					return loc[0], loc[1]
				}
			}
			continue
		}
		rest, _, _ := strings.Cut(s[loc[1]:], " #")
		if !toRe.MatchString(rest) {
			return loc[0], loc[1]
		}
	}
	if n := len(all); n > 0 && all[n-1][0] >= head {
		return all[n-1][0], all[n-1][1]
	}
	return -1, -1
}

// IsRedirect reports whether a rule is a redirect: rule, also a wrong one.
func IsRedirect(s string) bool {
	return redirectRe.MatchString(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "!")))
}

// BrowserRedirect reports whether a rule is one of BrowserGone.
func BrowserRedirect(s string) bool {
	if s = strings.TrimSpace(s); !redirectRe.MatchString(s) {
		return false
	}
	browser, _ := redirectOptions(s)
	return browser
}

// CutRedirect cuts a redirect: rule in what it is about and where it leads.
// ok is false when the ;to: part is missing.
func CutRedirect(s string) (from, to string, ok bool) {
	_, rest, _ := strings.Cut(s, ":")
	if i, j := cutTo(s); i >= 0 {
		return strings.TrimSpace(s[len(s)-len(rest) : i]), strings.TrimSpace(s[j:]), true
	}
	return strings.TrimSpace(rest), "", false
}

// RedirectTo is where the ;to: part of a redirect: rule starts.
func RedirectTo(s string) (at int, ok bool) {
	if at, _ = cutTo(s); at < 0 {
		return 0, false
	}
	return at, true
}

// stripRedirect is StripComment for a redirect: rule, whose /regex/ may have
// " #" in it.
func stripRedirect(s string) string {
	s = strings.TrimSpace(s)
	at := 0
	if i, j := cutTo(s); i >= 0 {
		from := strings.TrimSpace(s[strings.IndexByte(s, ':')+1 : i])
		if strings.HasPrefix(from, "/") || strings.HasPrefix(from, "re:") {
			at = j
		}
	}
	if i := strings.Index(s[at:], " #"); i >= 0 {
		s = strings.TrimSpace(s[:at+i])
	}
	return s
}

// redirectOptions is the [...] of a redirect: rule, browser what it says:
// mode=browser.
func redirectOptions(s string) (browser bool, err error) {
	s = strings.TrimSpace(s[len("redirect"):])
	if strings.HasPrefix(s, ":") {
		return false, nil
	}
	opts, rest, ok := strings.Cut(s[1:], "]")
	if !ok || !strings.HasPrefix(strings.TrimSpace(rest), ":") {
		return false, errors.New("write the option as in " + connectExample)
	}
	seen := false
	for _, o := range strings.FieldsFunc(opts, func(c rune) bool { return c == ';' || c == ',' }) {
		k, v, _ := strings.Cut(o, "=")
		v = strings.ToLower(strings.TrimSpace(v))
		switch {
		case !strings.EqualFold(strings.TrimSpace(k), "mode"):
			return false, fmt.Errorf("redirect: takes the option mode= only, not %q", strings.TrimSpace(o))
		case v != "connect" && v != "browser":
			return false, fmt.Errorf("mode must be connect, not %q", v)
		case seen:
			return false, errors.New("mode= stands there twice")
		}
		seen, browser = true, v == "browser"
	}
	if !seen {
		return false, errors.New("write the option as in " + connectExample)
	}
	return browser, nil
}

const (
	browserPrefix  = "redirect[mode=browser]:"
	connectExample = "redirect[mode=connect]:old.example.com;to:new.example.com"
)

func normalizeRedirect(s string) string {
	s = stripRedirect(s)
	neg := ""
	if strings.HasPrefix(s, "!") {
		neg, s = "!", strings.TrimSpace(s[1:])
	}
	browser, err := redirectOptions(s)
	if err != nil {
		return neg + s // parseRedirect says what is wrong
	}
	prefix := RedirectPrefix
	if browser {
		prefix = browserPrefix
	}
	from, to, ok := CutRedirect(s)
	if p, err := parseNet(from); err == nil {
		from = netText(p)
	} else if from != "" && !wrongNet(from) {
		from = Normalize(from)
	}
	if !ok {
		return neg + prefix + from
	}
	if a, err := parseAddr(to); err == nil {
		to = a.String()
	} else {
		to = strings.TrimSuffix(strings.ToLower(to), ".")
	}
	return neg + prefix + from + ";to:" + to
}

func parseRedirect(s string) (Pattern, error) {
	p := Pattern{Raw: s}
	const example = "redirect:old.example.com;to:new.example.com"
	browser, err := redirectOptions(s)
	if err != nil {
		return p, err
	}
	p.Browser = browser
	from, to, ok := CutRedirect(s)
	switch {
	case !ok || to == "":
		return p, errors.New("say where it leads, as in " + example)
	case from == "":
		return p, errors.New("write a site or an address after redirect:, as in " + example)
	}
	if a, err := netip.ParseAddr(to); err == nil && !CanLeadTo(a) {
		return p, fmt.Errorf("a redirect cannot lead to %s", to)
	} else if err != nil && !isName(to) {
		return p, fmt.Errorf("to: takes one name or one address, without a port or path, not %q", to)
	}
	if n, err := parseNet(from); err == nil {
		if n.IsSingleIP() && n.Addr().String() == to {
			return p, errors.New("the redirect leads to where it starts")
		}
		p.Kind, p.Value, p.To = CIDR, n.String(), to
		return p, nil
	}
	if wrongNet(from) {
		return p, fmt.Errorf("%q is not an address or address range", from)
	}
	if IsRoute(from) || IsRedirect(from) || IsExtension(from) || startsExpr(from) || strings.HasPrefix(from, "(") && !HasGroup(from) {
		return p, errors.New("redirect: takes one site or address; write a line for each")
	}
	q, err := Parse(from)
	if err != nil {
		return p, err
	}
	if m := q.Mistake(); m != "" && q.wrong == "" { // an old pattern with | still loads
		return p, errors.New(m)
	}
	if q.Negate || q.Drop || q.Session {
		return p, errors.New("redirect: must be followed by a site or an address")
	}
	for _, a := range q.Alternatives() {
		if numeric(a.Value) && (a.Kind == Suffix || a.Kind == Exact) {
			return p, fmt.Errorf("%q is not an address or address range", from)
		}
		if a.Kind == Exact && a.Value == to {
			return p, errors.New("the redirect leads to where it starts")
		}
	}
	q.Raw, q.To, q.Browser = s, to, browser
	return q, nil
}

// numeric: a name that ends in a number is a mistyped address (1.2.3.400).
func numeric(name string) bool {
	last := name[strings.LastIndexByte(name, '.')+1:]
	return strings.Trim(last, "0123456789") == ""
}

// isName: a name in the internet.
func isName(s string) bool { return validDomain(s) && strings.Contains(s, ".") && !numeric(s) }

// ParseSite reads one site to lead to, as it stands in a web address: a name,
// also in other letters, or an address. It has no port. ok: it is one.
func ParseSite(s string) (site string, ok bool) {
	if a, err := parseAddr(s); err == nil {
		return a.String(), CanLeadTo(a)
	}
	site = strings.ToLower(strings.TrimSuffix(s, "."))
	if strings.IndexFunc(site, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 {
		var err error
		if site, err = idna.Lookup.ToASCII(site); err != nil {
			return "", false
		}
	}
	return site, isName(site)
}

// CanLeadTo reports whether a redirect may lead to an address: not to the
// device itself (the rule may run on another, a router, that would be meant
// then), nor to one that is no single device's.
func CanLeadTo(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.Zone() == "" && !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast() &&
		!a.IsLinkLocalUnicast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// parseAddr reads an address, also with the brackets of a web address.
func parseAddr(s string) (netip.Addr, error) {
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	a, err := netip.ParseAddr(s)
	return a.Unmap(), err
}

// parseNet reads an address or a range, also after cidr: or ip:.
func parseNet(s string) (netip.Prefix, error) {
	if k, v, ok := strings.Cut(s, ":"); ok && (strings.EqualFold(k, "cidr") || strings.EqualFold(k, "ip")) {
		s = strings.TrimSpace(v)
	}
	if a, err := parseAddr(s); err == nil {
		if a.Zone() != "" {
			return netip.Prefix{}, errors.New("an address in a rule has no %")
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, err
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// wrongNet: what looks like a range and is none (192.0.2.0/33). As a name it
// would lose what is behind the slash.
func wrongNet(s string) bool {
	if k, v, ok := strings.Cut(s, ":"); ok && (strings.EqualFold(k, "cidr") || strings.EqualFold(k, "ip")) {
		s = strings.TrimSpace(v)
	}
	a, _, ok := strings.Cut(s, "/")
	if !ok {
		return false
	}
	if _, err := parseAddr(strings.TrimSpace(a)); err != nil {
		return false
	}
	_, err := parseNet(s)
	return err != nil
}

func netText(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// redirects are the redirect: rules of a set, ready to be asked.
type redirects struct {
	names index
	at    []int // for each pattern of names, its place in Set.Redirects
	nets  []redirectNet
}

type redirectNet struct {
	netip.Prefix
	at int
}

func newRedirects(list []Pattern) redirects {
	var r redirects
	var pats []Pattern
	for i, p := range list {
		if p.Kind != CIDR {
			pats, r.at = append(pats, p), append(r.at, i)
		} else if n, err := netip.ParsePrefix(p.Value); err == nil {
			r.nets = append(r.nets, redirectNet{n, i})
		}
	}
	r.names = newIndex(pats)
	return r
}

// HasRedirects reports whether the set has redirect: rules.
func (s *Set) HasRedirects() bool { return s != nil && len(s.Redirects) > 0 }

// Redirect returns the first redirect: rule for a connection to addr by name
// (either may be missing). One for the name comes before one for the address.
// Exclusions and drop: rules are the caller's to ask first. One that sends the
// browser on is not for where it sends it: the browser would never arrive.
func (s *Set) Redirect(name string, addr netip.Addr) (Pattern, bool) {
	if !s.HasRedirects() {
		return Pattern{}, false
	}
	s.once.Do(s.build)
	if name != "" {
		if i := s.red.names.first(name); i >= 0 {
			for _, at := range s.red.at[i:] {
				if p := s.Redirects[at]; p.Match(name) && !(p.Browser && p.To == name) {
					return p, true
				}
			}
		}
	}
	if addr = addr.Unmap(); addr.IsValid() {
		if i := slices.IndexFunc(s.red.nets, func(n redirectNet) bool {
			p := &s.Redirects[n.at]
			return n.Contains(addr) && !(p.Browser && (p.To == addr.String() || p.To == name))
		}); i >= 0 {
			return s.Redirects[s.red.nets[i].at], true
		}
	}
	return Pattern{}, false
}
