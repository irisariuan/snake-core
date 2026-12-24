package ruleset

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
)

// privateNets are private addresses (RFC 1918, RFC 4193): on the network
// the device is on, or on one behind a tunnel.
var privateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// linkNets are link-local, loopback, broadcast and multicast addresses.
var linkNets = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("ff00::/8"),
}

// LocalNetwork reports whether a is not an address of the internet: a
// private one, or one of LinkOnly.
func LocalNetwork(a netip.Addr) bool { return Private(a) || LinkOnly(a) }

// Private reports whether a is a private address.
func Private(a netip.Addr) bool { return within(privateNets, a) }

// LinkOnly reports whether a only means something on the network (or the
// device) itself: no tunnel can carry it anywhere.
func LinkOnly(a netip.Addr) bool { return within(linkNets, a) }

func within(nets []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ExcludedAddress reads an exclusion of an address or a range:
// !192.0.2.1, !192.0.2.0/24, !cidr:192.0.2.0/24 or !ip:192.0.2.1. ok is
// false for any other line. The router's rule format has exclusions for
// names only: it reads !192.0.2.1 as a name that no site has.
func ExcludedAddress(line string) (p netip.Prefix, ok bool, err error) {
	s, ok := strings.CutPrefix(match.StripComment(line), "!")
	if !ok {
		return p, false, nil
	}
	s = strings.TrimSpace(s)
	if k, v, found := strings.Cut(s, ":"); found && (strings.EqualFold(k, "cidr") || strings.EqualFold(k, "ip")) {
		p, err = ParsePrefix(v)
		return p, true, err
	}
	p, err = ParsePrefix(s)
	return p, err == nil, nil
}

// SplitExcluded takes the exclusions of addresses out of domain rules.
// The error is about the first bad one, which is left out.
func SplitExcluded(domains []string) (rest []string, nets []netip.Prefix, err error) {
	for _, d := range domains {
		p, ok, e := ExcludedAddress(d)
		switch {
		case !ok:
			rest = append(rest, d)
		case e != nil:
			if err == nil {
				err = fmt.Errorf("rule %q: %w", d, e)
			}
		default:
			nets = append(nets, p)
		}
	}
	return rest, nets, err
}

// ParsePrefix reads an address range or a single address.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not an address or address range", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	// ::ffff:192.0.2.1 is the IPv4 address: rules see it as that.
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}
