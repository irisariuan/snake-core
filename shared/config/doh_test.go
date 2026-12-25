package config

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestDNSLists(t *testing.T) {
	c := Default()
	c.DNSLists = DNSLists{
		DoHDomains:    []string{" DoH.Example.net. ", "", "# Google", "#dns.google", "doh.example.net"},
		DoHAddresses:  []string{"203.0.113.53", "2001:DB8::1/32", "198.51.100.7/24"},
		CanaryDomains: []string{},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.DNSLists.DoHDomains; !slices.Equal(got, []string{"doh.example.net", "# Google", "#dns.google"}) {
		t.Errorf("%q", got)
	}
	if got := c.DNSLists.DoHAddresses; !slices.Equal(got, []string{"203.0.113.53", "2001:db8::/32", "198.51.100.0/24"}) {
		t.Errorf("%q", got)
	}
	// None is not the same as the built-in ones, also when saved.
	b, _ := json.Marshal(c)
	var back Config
	if err := json.Unmarshal(b, &back); err != nil || back.DNSLists.CanaryDomains == nil {
		t.Errorf("%s %v", b, err)
	}
	if b, _ := json.Marshal(Default()); strings.Contains(string(b), "dns_lists") {
		t.Errorf("%s", b)
	}
	m := back.DNSLists.Matcher()
	for name, want := range map[string]bool{"doh.example.net": true, "A.DoH.Example.net.": true, "example.net": false, "dns.google": false, "": false} {
		if m.DoHName(name) != want {
			t.Errorf("name %q", name)
		}
	}
	for a, want := range map[string]bool{"203.0.113.53": true, "::ffff:203.0.113.53": true, "198.51.100.200": true, "2001:db8:1::1": true, "8.8.8.8": false} {
		if m.DoH(netip.MustParseAddr(a), nil) != want {
			t.Errorf("address %s", a)
		}
	}
	if !m.DoH(netip.MustParseAddr("192.0.2.1"), []string{"x.example", "doh.example.net"}) || m.Canary("use-application-dns.net") {
		t.Error("by name, or a canary name of an emptied list")
	}
	m = DNSLists{DoHDomains: []string{}}.Matcher()
	if m.DoHName("dns.google") || !m.Canary("use-application-dns.net") || !m.DoH(netip.MustParseAddr("8.8.8.8"), nil) {
		t.Error("the other lists are not the built-in ones")
	}
}

func TestDNSListsRefused(t *testing.T) {
	for _, l := range []DNSLists{
		{DoHDomains: []string{"https://dns.google"}}, {DoHDomains: []string{"*.example.net"}}, {DoHDomains: []string{"1.1.1.1"}}, {CanaryDomains: []string{"1.1.1.1"}}, {DoHAddresses: []string{"::ffff:1.2.3.0/120"}}, {CanaryDomains: []string{"a b"}},
		{DoHAddresses: []string{"dns.google"}}, {DoHAddresses: []string{"fe80::1%en0"}}, {DoHAddresses: []string{"1.2.3.4/33"}},
		{DoHDomains: make([]string, maxDNSLines+1)}, {DoHDomains: []string{"#" + strings.Repeat("x", maxDNSLine)}},
	} {
		c := Default()
		c.DNSLists = l
		if c.Validate() == nil {
			t.Errorf("taken: %.80q", l)
		}
	}
	c := Default()
	if c.DNSLists = PresetDNSLists(); c.Validate() != nil || !slices.Equal(c.DNSLists.DoHAddresses, PresetDNSLists().DoHAddresses) {
		t.Error("the built-in lists are not in their own form")
	}
}
