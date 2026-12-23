package match

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseRedirect(t *testing.T) {
	for in, want := range map[string]struct {
		raw, value, to string
		kind           Kind
	}{
		"redirect:a.example;to:b.example":                    {"redirect:a.example;to:b.example", "a.example", "b.example", Suffix},
		" Redirect: A.Example. ; To: B.Example.  # moved":    {"redirect:a.example;to:b.example", "a.example", "b.example", Suffix},
		"redirect:=a.example;to:192.0.2.1":                   {"redirect:=a.example;to:192.0.2.1", "a.example", "192.0.2.1", Exact},
		"redirect:https://a.example/x;to:[2001:DB8::1]":      {"redirect:a.example;to:2001:db8::1", "a.example", "2001:db8::1", Suffix},
		"redirect:*.a.example;to:b.example":                  {"redirect:*.a.example;to:b.example", "*.a.example", "b.example", Glob},
		"redirect:/^x;to:y #\\.example$/;to:b.example # c":   {"redirect:/^x;to:y #\\.example$/;to:b.example", "^x;to:y #\\.example$", "b.example", Regex},
		"redirect:/^a$/;to:b.example # was /x/;to:c.example": {"redirect:/^a$/;to:b.example", "^a$", "b.example", Regex},
		"Redirect[Mode=Browser] : a.example;to:b.example":    {"redirect[mode=browser]:a.example;to:b.example", "a.example", "b.example", Suffix},
		"redirect[mode=connect]:a.example;to:b.example":      {"redirect:a.example;to:b.example", "a.example", "b.example", Suffix},
		"redirect[mode=browser]:192.0.2.0/24;to:b.example":   {"redirect[mode=browser]:192.0.2.0/24;to:b.example", "192.0.2.0/24", "b.example", CIDR},
		"redirect:192.0.2.7;to:b.example":                    {"redirect:192.0.2.7;to:b.example", "192.0.2.7/32", "b.example", CIDR},
		"redirect:cidr:192.0.2.7/24;to:::ffff:198.51.100.1":  {"redirect:192.0.2.0/24;to:198.51.100.1", "192.0.2.0/24", "198.51.100.1", CIDR},
		"redirect:2001:db8::7;to:2001:db8::8":                {"redirect:2001:db8::7;to:2001:db8::8", "2001:db8::7/128", "2001:db8::8", CIDR},
		"redirect:a.example;to:www.a.example":                {"redirect:a.example;to:www.a.example", "a.example", "www.a.example", Suffix},
	} {
		p, err := Parse(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if p.Browser != strings.HasPrefix(want.raw, "redirect[") || p.Raw != want.raw || p.Value != want.value || p.To != want.to || p.Kind != want.kind {
			t.Errorf("%q: %+v", in, p)
		}
		if again := Normalize(p.Raw); again != p.Raw {
			t.Errorf("%q: normalised again: %q", p.Raw, again)
		}
	}
	for in, want := range map[string]string{
		"redirect:a.example":                             "where it leads",
		"redirect:a.example;to:":                         "where it leads",
		"redirect:;to:b.example":                         "after redirect:",
		"redirect[ttl=5m]:a.example;to:b.example":        "the option mode=",
		"redirect[mode=x]:a.example;to:b.example":        "connect or browser",
		"redirect[]:a.example;to:b.example":              "as in redirect[mode=browser]",
		"redirect[mode=browser;mode=connect]:a.b;to:b.c": "twice",
		"redirect[mode=browser:a.example;to:b.example":   "as in redirect[mode=browser]",
		"!redirect:a.example;to:b.example":               "cannot be combined",
		"redirect:!a.example;to:b.example":               "followed by",
		"redirect:drop:a.example;to:b.example":           "followed by",
		"redirect:or:(a.example,c.example);to:b.ex":      "a line for each",
		"redirect:a.example;to:b.example:8080":           "without a port",
		"redirect:a.example;to:https://b.example":        "without a port",
		"redirect:a.example;to:*.b.example":              "one name",
		"redirect:a.example;to:b":                        "one name",
		"redirect:a.example;to:192.0.2.400":              "one name",
		"redirect:192.0.2.400;to:b.example":              "not an address",
		"redirect:192.0.2.0/33;to:b.example":             "not an address",
		"redirect:192.0.2.0/255.255.255.0;to:b.ex":       "not an address",
		"redirect:cidr:2001:db8::/200;to:b.example":      "not an address",
		"redirect:a.example;to:127.0.0.1":                "cannot lead",
		"redirect:a.example;to:0.0.0.0":                  "cannot lead",
		"redirect:a.example;to:::ffff:127.0.0.1":         "cannot lead",
		"redirect:a.example;to:224.0.0.1":                "cannot lead",
		"redirect:a.example;to:fe80::1%eth0":             "cannot lead",
		"redirect:=a.example;to:a.example":               "where it starts",
		"redirect:192.0.2.1;to:192.0.2.1":                "where it starts",
		"redirect:asn:1;to:b.example":                    "",
		"drop:redirect:a.example;to:b.example":           "",
		"session:redirect:a.example;to:b.example":        "",
		"route:redirect:a.example":                       "",
	} {
		_, errs := Compile([]string{in})
		if len(errs) != 1 || !strings.Contains(errs[0].Error, want) {
			t.Errorf("%q: %v, want %q", in, errs, want)
		}
	}
	// No redirect: rules.
	for _, in := range []string{"redirect.example", "redirect-me.example"} {
		if p, err := Parse(in); err != nil || p.To != "" {
			t.Errorf("%q: %+v %v", in, p, err)
		}
	}
}

func TestRedirect(t *testing.T) {
	s, errs := Compile([]string{
		"a.example",
		"redirect:192.0.2.0/24;to:net.example",
		"redirect:~shop;to:first.example",
		"redirect:a.example;to:b.example",
		"redirect:shop.example;to:late.example",
		"redirect:b.example;to:a.example",
	})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	in, out := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("198.51.100.1")
	for _, c := range []struct {
		name string
		addr netip.Addr
		want string
	}{
		{"a.example", out, "b.example"},
		{"www.a.example", in, "b.example"}, // the name before the address
		{"b.example", out, "a.example"},
		{"shop.example", out, "first.example"},
		{"other.example", in, "net.example"},
		{"", netip.MustParseAddr("::ffff:192.0.2.9"), "net.example"},
		{"other.example", out, ""},
		{"a.example", netip.Addr{}, "b.example"},
		{"", netip.Addr{}, ""},
	} {
		if p, ok := s.Redirect(c.name, c.addr); p.To != c.want || ok != (c.want != "") {
			t.Errorf("%s %v: %q %v, want %q", c.name, c.addr, p.To, ok, c.want)
		}
	}
	if (&Set{}).HasRedirects() || (*Set)(nil).HasRedirects() || !s.HasRedirects() {
		t.Error("HasRedirects")
	}
}

// Where it sends the browser is not sent on again, or it would never arrive.
func TestRedirectBrowserArrives(t *testing.T) {
	s, errs := Compile([]string{"redirect[mode=browser]:a.example;to:www.a.example", "redirect[mode=browser]:192.0.2.0/24;to:192.0.2.1", "redirect[mode=browser]:203.0.113.7;to:here.example", "redirect:~www;to:late.example"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for _, c := range []struct{ name, addr, want string }{
		{"a.example", "192.0.2.9", "www.a.example"},
		{"x.a.example", "198.51.100.1", "www.a.example"},
		{"www.a.example", "198.51.100.1", "late.example"},
		{"", "192.0.2.9", "192.0.2.1"},
		{"", "192.0.2.1", ""},
		{"", "203.0.113.7", "here.example"},
		{"here.example", "203.0.113.7", ""},
	} {
		if p, _ := s.Redirect(c.name, netip.MustParseAddr(c.addr)); p.To != c.want {
			t.Errorf("%s %s: %q, want %q", c.name, c.addr, p.To, c.want)
		}
	}
}
