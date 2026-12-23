package config

import (
	"net/netip"
	"strings"

	"github.com/irisariuan/snake-core/shared/dnslists"
)

// The well-known DNS-over-HTTPS resolvers that a policy's BlockDoH
// refuses: the router's presets (shared/dnslists).
var (
	// DoHDomains are DoH host names; their subdomains count too.
	DoHDomains = dnslists.Active(dnslists.DoHDomains)
	// DoHAddresses are resolvers that answer DoH by address.
	DoHAddresses = mustPrefixes(dnslists.Active(dnslists.DoHAddresses)...)
	// CanaryDomains make Firefox turn its DNS over HTTPS off and Apple
	// devices turn iCloud Private Relay off when they get "no such name".
	CanaryDomains = dnslists.Active(dnslists.CanaryDomains)
)

func mustPrefixes(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else {
			a := netip.MustParseAddr(s)
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// IsCanary reports whether name is a canary name.
func IsCanary(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, d := range CanaryDomains {
		if name == d {
			return true
		}
	}
	return false
}

// IsDoHName reports whether name is a well-known DoH host name.
func IsDoHName(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, d := range DoHDomains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// IsDoH reports whether a connection to dst, looked up under names, goes
// to a well-known DoH resolver.
func IsDoH(dst netip.Addr, names []string) bool {
	dst = dst.Unmap()
	for _, p := range DoHAddresses {
		if p.Contains(dst) {
			return true
		}
	}
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		for _, d := range DoHDomains {
			if n == d || strings.HasSuffix(n, "."+d) {
				return true
			}
		}
	}
	return false
}
