package config

import (
	"net/netip"
	"strings"
)

// The well-known DNS-over-HTTPS resolvers that a policy's BlockDoH
// refuses, copied from the router's presets (snake
// internal/config/dohlists.go, DefaultDoHDomains and
// DefaultDoHAddresses).

// DoHDomains are DoH host names; their subdomains count too.
var DoHDomains = []string{
	"dns.google", "dns.google.com", "8888.google",
	"cloudflare-dns.com", "mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com", "one.one.one.one",
	"1dot1dot1dot1.cloudflare-dns.com", "security.cloudflare-dns.com", "family.cloudflare-dns.com",
	"dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
	"doh.opendns.com", "doh.familyshield.opendns.com",
	"dns.adguard.com", "dns.adguard-dns.com", "dns-family.adguard.com", "unfiltered.adguard-dns.com",
	"dns.nextdns.io", "doh.cleanbrowsing.org", "doh.dns.sb", "dns.controld.com", "freedns.controld.com",
	"doh.mullvad.net", "dns.mullvad.net",
	"dns.alidns.com", "doh.pub", "doh.360.cn",
	"doh.libredns.gr", "dns.digitale-gesellschaft.ch", "dns.switch.ch", "doh.applied-privacy.net",
	"dns.brahma.world", "ordns.he.net",
}

// DoHAddresses are resolvers that answer DoH by address.
var DoHAddresses = mustPrefixes(
	"1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
	"2606:4700:4700::1111", "2606:4700:4700::1001", "2606:4700:4700::1112", "2606:4700:4700::1002",
	"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
	"9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",
	"2620:fe::fe", "2620:fe::9", "2620:fe::11",
	"94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
	"208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",
	"45.90.28.0/24", "45.90.30.0/24", "2a07:a8c0::/32", "2a07:a8c1::/32",
	"185.228.168.168", "185.228.169.168",
	"76.76.2.0/24", "76.76.10.0/24",
	"194.242.2.2", "2a07:e340::2",
	"185.222.222.222", "45.11.45.11", "2a0d:2a00:1::",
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

// CanaryDomains make Firefox turn its DNS over HTTPS off and Apple
// devices turn iCloud Private Relay off when they get "no such name"
// (snake DefaultCanaryDomains).
var CanaryDomains = []string{"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com"}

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
