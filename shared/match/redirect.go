package match

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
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
// notice: it still asks for the name it was given.
//
// The policy with the rule carries the connection, and looks the new name up
// as it does its other names. Exclusions (!) and drop: rules come first; a
// redirect comes before session:, if:, route: and include rules. Only the
// name the program asked for counts, not what it is an alias of. Where a
// redirect leads is not looked at again, so a;to:b with b;to:a swaps the two.

// RedirectPrefix marks a rule that leads connections elsewhere.
const RedirectPrefix = "redirect:"

var (
	redirectRe = regexp.MustCompile(`(?i)^redirect\s*[:\[]`)
	// The last one: a regular expression in front may have it too.
	toRe = regexp.MustCompile(`(?i)^(.*);\s*to\s*:(.*)$`)
)

// IsRedirect reports whether a rule is a redirect: rule, also a wrong one.
func IsRedirect(s string) bool {
	return redirectRe.MatchString(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "!")))
}

// CutRedirect cuts a redirect: rule in what it is about and where it leads.
// ok is false when the ;to: part is missing.
func CutRedirect(s string) (from, to string, ok bool) {
	_, rest, _ := strings.Cut(s, ":")
	if m := toRe.FindStringSubmatch(rest); m != nil {
		return strings.TrimSpace(m[1]), strings.TrimSpace(m[2]), true
	}
	return strings.TrimSpace(rest), "", false
}

// RedirectTo is where the ;to: part of a redirect: rule starts.
func RedirectTo(s string) (at int, ok bool) {
	loc := toRe.FindStringSubmatchIndex(s)
	if loc == nil || loc[3] < strings.IndexByte(s, ':') {
		return 0, false
	}
	return loc[3], true
}

// stripRedirect is StripComment for a redirect: rule, whose /regex/ may have
// " #" in it.
func stripRedirect(s string) string {
	s = strings.TrimSpace(s)
	at := 0
	if loc := toRe.FindStringSubmatchIndex(s); loc != nil {
		from := strings.TrimSpace(s[strings.IndexByte(s, ':')+1 : loc[3]])
		if strings.HasPrefix(from, "/") || strings.HasPrefix(from, "re:") {
			at = loc[4]
		}
	}
	if i := strings.Index(s[at:], " #"); i >= 0 {
		s = strings.TrimSpace(s[:at+i])
	}
	return s
}

func normalizeRedirect(s string) string {
	s = stripRedirect(s)
	neg := ""
	if strings.HasPrefix(s, "!") {
		neg, s = "!", strings.TrimSpace(s[1:])
	}
	if !strings.HasPrefix(strings.TrimSpace(s[len("redirect"):]), ":") {
		return neg + s // options: parseRedirect says there are none
	}
	from, to, ok := CutRedirect(s)
	if p, err := parseNet(from); err == nil {
		from = netText(p)
	} else if from != "" {
		from = Normalize(from)
	}
	if !ok {
		return neg + RedirectPrefix + from
	}
	if a, err := parseAddr(to); err == nil {
		to = a.String()
	} else {
		to = strings.TrimSuffix(strings.ToLower(to), ".")
	}
	return neg + RedirectPrefix + from + ";to:" + to
}

func parseRedirect(s string) (Pattern, error) {
	p := Pattern{Raw: s}
	const example = "redirect:old.example.com;to:new.example.com"
	if !strings.HasPrefix(s, RedirectPrefix) {
		return p, errors.New("redirect: takes no options, as in " + example)
	}
	from, to, ok := CutRedirect(s)
	switch {
	case !ok || to == "":
		return p, errors.New("say where it leads, as in " + example)
	case from == "":
		return p, errors.New("write a site or an address after redirect:, as in " + example)
	}
	if a, err := netip.ParseAddr(to); err == nil {
		if !CanLeadTo(a) {
			return p, fmt.Errorf("a redirect cannot lead to %s", to)
		}
	} else if !validDomain(to) || !strings.Contains(to, ".") || numeric(to) {
		return p, fmt.Errorf("to: takes one name or one address, without a port or path, not %q", to)
	}
	if n, err := parseNet(from); err == nil {
		if n.IsSingleIP() && n.Addr().String() == to {
			return p, errors.New("the redirect leads to where it starts")
		}
		p.Kind, p.Value, p.To = CIDR, n.String(), to
		return p, nil
	}
	if IsRoute(from) || IsRedirect(from) || startsExpr(from) || strings.HasPrefix(from, "(") {
		return p, errors.New("redirect: takes one site or address; write a line for each")
	}
	q, err := Parse(from)
	if err != nil {
		return p, err
	}
	if m := q.Mistake(); m != "" {
		return p, errors.New(m)
	}
	if q.Negate || q.Drop || q.Session {
		return p, errors.New("redirect: must be followed by a site or an address")
	}
	if numeric(q.Value) && (q.Kind == Suffix || q.Kind == Exact) {
		return p, fmt.Errorf("%q is not an address or address range", from)
	}
	if q.Kind == Exact && q.Value == to {
		return p, errors.New("the redirect leads to where it starts")
	}
	q.Raw, q.To = s, to
	return q, nil
}

// numeric: a name that ends in a number is a mistyped address (1.2.3.400).
func numeric(name string) bool {
	last := name[strings.LastIndexByte(name, '.')+1:]
	return strings.Trim(last, "0123456789") == ""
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
// Exclusions and drop: rules are the caller's to ask first.
func (s *Set) Redirect(name string, addr netip.Addr) (Pattern, bool) {
	if !s.HasRedirects() {
		return Pattern{}, false
	}
	s.once.Do(s.build)
	if name != "" {
		if i := s.red.names.first(name); i >= 0 {
			return s.Redirects[s.red.at[i]], true
		}
	}
	if addr = addr.Unmap(); addr.IsValid() {
		if i := slices.IndexFunc(s.red.nets, func(n redirectNet) bool { return n.Contains(addr) }); i >= 0 {
			return s.Redirects[s.red.nets[i].at], true
		}
	}
	return Pattern{}, false
}
