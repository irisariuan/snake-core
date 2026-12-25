package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/irisariuan/snake-core/shared/dnslists"
)

// DNSLists are the lists behind BlockDoH and DoHCanary, for the whole device,
// as the router's settings of the same names. nil: the built-in list
// (PresetDNSLists), which grows with new versions; empty: none. An entry a
// line; one that starts with # is a comment or switched off.
type DNSLists struct {
	// DoHDomains are DoH host names; their subdomains count too.
	DoHDomains []string `json:"doh_domains,omitzero"`
	// DoHAddresses are the addresses and ranges of servers that answer DoH.
	DoHAddresses []string `json:"doh_addresses,omitzero"`
	// CanaryDomains make Firefox turn its DNS over HTTPS off and Apple
	// devices turn iCloud Private Relay off when they get "no such name".
	CanaryDomains []string `json:"canary_domains,omitzero"`
}

// PresetDNSLists are the built-in lists, ready to be edited. They are shared:
// do not change them.
func PresetDNSLists() DNSLists {
	return DNSLists{dnslists.DoHDomains, dnslists.DoHAddresses, dnslists.CanaryDomains}
}

// maxDNSLines is the most lines a list may have, and maxDNSLine the most
// bytes a line: phones keep them in little memory.
const (
	maxDNSLines = 5000
	maxDNSLine  = 300
)

var dnsHost = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// validate brings the entries into one form and refuses what is none.
func (l *DNSLists) validate() error {
	host := func(s string) (string, bool) {
		s = strings.TrimSuffix(strings.ToLower(s), ".")
		// An address here would block nothing: only names are looked for.
		_, err := netip.ParseAddr(s)
		return s, err != nil && len(s) <= 253 && dnsHost.MatchString(s)
	}
	for _, x := range []struct {
		list *[]string
		read func(string) (string, bool)
		no   string
	}{
		{&l.DoHDomains, host, "server names: %q is not a host name"},
		{&l.DoHAddresses, readAddresses, "server addresses: %q is not an address or range"},
		{&l.CanaryDomains, host, "turn-off names: %q is not a host name"},
	} {
		if *x.list == nil {
			continue
		}
		if len(*x.list) > maxDNSLines {
			return fmt.Errorf("a list of DNS servers has more than %d lines", maxDNSLines)
		}
		out, seen := []string{}, map[string]bool{}
		for _, line := range *x.list {
			if line = strings.TrimSpace(line); line == "" {
				continue
			}
			if len(line) > maxDNSLine {
				return fmt.Errorf("a line in a list of DNS servers is longer than %d bytes", maxDNSLine)
			}
			if !strings.HasPrefix(line, "#") {
				s, ok := x.read(line)
				if !ok {
					return fmt.Errorf(x.no, line)
				}
				if seen[s] {
					continue
				}
				line, seen[s] = s, true
			}
			out = append(out, line)
		}
		*x.list = out
	}
	return nil
}

// Tidy checks the lists and leaves out those that are the built-in ones, so
// that they go on growing with new versions.
func (l *DNSLists) Tidy() error {
	if err := l.validate(); err != nil {
		return err
	}
	preset := PresetDNSLists()
	if err := preset.validate(); err != nil {
		return err
	}
	for _, x := range [][2]*[]string{{&l.DoHDomains, &preset.DoHDomains}, {&l.DoHAddresses, &preset.DoHAddresses}, {&l.CanaryDomains, &preset.CanaryDomains}} {
		if *x[0] != nil && slices.Equal(*x[0], *x[1]) {
			*x[0] = nil
		}
	}
	return nil
}

func readAddresses(s string) (string, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		// Connections never go to IPv4 written as IPv6 (::ffff:1.2.3.0/120).
		return p.Masked().String(), !p.Addr().Is4In6()
	}
	a, err := netip.ParseAddr(s)
	return a.String(), err == nil && a.Zone() == ""
}

// DNSMatcher answers what DNSLists hold.
type DNSMatcher struct {
	doh, canary map[string]bool
	addrs       map[netip.Addr]bool
	nets        []netip.Prefix
}

var presetMatcher = sync.OnceValue(func() *DNSMatcher { return PresetDNSLists().matcher() })

// Matcher compiles the lists, the built-in ones where they are nil. Entries
// that are not valid are left out.
func (l DNSLists) Matcher() *DNSMatcher {
	if l.DoHDomains == nil && l.DoHAddresses == nil && l.CanaryDomains == nil {
		return presetMatcher()
	}
	preset := PresetDNSLists()
	if l.DoHDomains == nil {
		l.DoHDomains = preset.DoHDomains
	}
	if l.DoHAddresses == nil {
		l.DoHAddresses = preset.DoHAddresses
	}
	if l.CanaryDomains == nil {
		l.CanaryDomains = preset.CanaryDomains
	}
	return l.matcher()
}

func (l DNSLists) matcher() *DNSMatcher {
	m := &DNSMatcher{doh: map[string]bool{}, canary: map[string]bool{}, addrs: map[netip.Addr]bool{}}
	for _, s := range dnslists.Active(l.DoHDomains) {
		m.doh[lowerName(s)] = true
	}
	for _, s := range dnslists.Active(l.CanaryDomains) {
		m.canary[lowerName(s)] = true
	}
	for _, s := range dnslists.Active(l.DoHAddresses) {
		if a, err := netip.ParseAddr(s); err == nil {
			m.addrs[a.Unmap()] = true
		} else if p, err := netip.ParsePrefix(s); err == nil {
			m.nets = append(m.nets, p.Masked())
		}
	}
	return m
}

func lowerName(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

// Canary reports whether name is a canary name.
func (m *DNSMatcher) Canary(name string) bool { return m.canary[lowerName(name)] }

// DoHName reports whether name is that of a DoH server, or below one.
func (m *DNSMatcher) DoHName(name string) bool {
	for name = lowerName(name); name != ""; {
		if m.doh[name] {
			return true
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return false
}

// DoH reports whether a connection to dst, looked up under names, goes to a
// DoH server.
func (m *DNSMatcher) DoH(dst netip.Addr, names []string) bool {
	dst = dst.Unmap()
	if m.addrs[dst] {
		return true
	}
	for _, p := range m.nets {
		if p.Contains(dst) {
			return true
		}
	}
	for _, n := range names {
		if m.DoHName(n) {
			return true
		}
	}
	return false
}
