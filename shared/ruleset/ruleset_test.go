package ruleset

import (
	"net/netip"
	"testing"
	"time"
)

func TestPrefixes(t *testing.T) {
	var all []netip.Prefix
	for _, p := range []string{"203.0.113.0/24", "0.0.0.0/0", "::/0", "192.168.0.0/16", "8.0.0.0/8", "8.8.8.0/24", "8.8.8.0/25",
		"2001:db8::/32", "2001:db8:1::/48", "10.1.0.0/16", "9.9.9.9/32", "64.0.0.0/3", "fd00::/8"} {
		all = append(all, netip.MustParsePrefix(p))
	}
	s := NewPrefixes(all)
	if s.Len() != 4 {
		t.Errorf("%v", s.list)
	}
	for a, want := range map[string]bool{"203.0.113.255": true, "203.0.114.0": false, "203.0.112.255": false, "8.8.8.200": true, "8.255.0.1": true,
		"9.9.9.9": true, "9.9.9.10": false, "2001:db8:ffff::1": true, "2001:db9::": false, "0.0.0.0": false, "192.168.1.1": false, "ff00::": false} {
		if got := s.Contains(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
	if NewPrefixes(all[1:4]) != nil {
		t.Error("nothing usable left, but not nil")
	}
}

// The order of a policy's rules, and what else an answer says.
func TestMatch(t *testing.T) {
	ranges := func(n int) *Prefixes {
		if n != 64500 {
			return nil
		}
		return NewPrefixes([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})
	}
	d := Compile("", []string{
		"example.com", "!ok.example.com", "!192.0.2.9", "drop[type=pretend]:ads.example.com", "drop:cidr:198.51.100.0/24",
		"redirect:old.example;to:new.example", "redirect[mode=browser]:web.example;to:site.example",
	}, []int{64500, 64501}, []string{"192.0.2.0/24"}, ranges)
	own := Compile("app:(name:x):", []string{"example.com", "drop:example.net"}, nil, nil, nil)
	for _, c := range []struct {
		name, dst string
		rules     []*Rules
		want      Answer
	}{
		{"www.example.com", "", []*Rules{d}, Answer{What: Route, Rule: "example.com"}},
		{"ok.example.com", "192.0.2.1", []*Rules{d}, Answer{What: Leave}},
		{"", "192.0.2.9", []*Rules{d}, Answer{What: Leave}},
		{"", "192.0.2.1", []*Rules{d}, Answer{What: Route, Rule: "cidr:192.0.2.0/24"}},
		{"", "203.0.113.7", []*Rules{d}, Answer{What: Route, Rule: "asn:64500"}},
		{"a.ads.example.com", "192.0.2.1", []*Rules{d}, Answer{What: Drop, Rule: "drop[type=pretend]:ads.example.com", DropType: "pretend"}},
		{"www.example.com", "198.51.100.1", []*Rules{d}, Answer{What: Drop, Rule: "drop:cidr:198.51.100.0/24"}},
		{"old.example", "", []*Rules{d}, Answer{What: Route, Rule: "redirect:old.example;to:new.example", To: "new.example"}},
		{"web.example", "", []*Rules{d}, Answer{What: Route, Rule: "redirect[mode=browser]:web.example;to:site.example", To: "site.example", Browser: true}},
		{"other.example", "8.8.8.8", []*Rules{d}, Answer{}},
		{"example.net", "192.0.2.1", []*Rules{d, own}, Answer{What: Drop, Rule: "app:(name:x):drop:example.net"}},
		{"ok.example.com", "", []*Rules{own, d}, Answer{What: Leave}},
	} {
		f := Flow{Dst: netip.MustParseAddr("8.8.8.8")}
		if c.name != "" {
			f.Names = []string{c.name}
		}
		if c.dst != "" {
			f.Dst = netip.MustParseAddr(c.dst)
		}
		if got := Match(1, c.rules, f); got != c.want {
			t.Errorf("%s %s: %+v, want %+v", c.name, c.dst, got, c.want)
		}
	}
	if m := d.Missing(); len(m) != 1 || m[0] != 64501 {
		t.Error("missing:", m)
	}
}

// A device's own connections and lookups decide for it alone.
func TestDeviceSessions(t *testing.T) {
	now := time.Unix(1e9, 0)
	s := NewSessions()
	s.Now = func() time.Time { return now }
	d := Compile("", []string{"if:a.example;then:route:cdn.example;else:drop:cdn.example"}, nil, nil, nil)
	cdn := netip.MustParseAddr("192.0.2.2")
	c := s.Opened("phone", []string{"a.example"}, netip.MustParseAddr("192.0.2.1"))
	for _, device := range []string{"phone", "tv"} {
		d.Looked(s, 1, device, []string{"cdn.example"}, []netip.Addr{cdn})
	}
	what := func(device string) Found {
		return Match(1, []*Rules{d}, Flow{Device: device, Dst: cdn, Sessions: s}).What
	}
	if p, tv := what("phone"), what("tv"); p != Route || tv != Drop {
		t.Error("by the address:", p, tv)
	}
	if open, held := s.Size("tv"); open != 1 || held != 1 {
		t.Error("open:", open, "sessions of the tv:", held)
	}
	c.Close()
	s.Prune(func(int) map[string]bool { return nil })
	if what("phone") != None || what("tv") != None {
		t.Error("the rules are gone, their sessions are not")
	}
}
