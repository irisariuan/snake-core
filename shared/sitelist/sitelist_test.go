package sitelist

import (
	"slices"
	"strings"
	"testing"
)

// before is how the list was matched when it had only names, "*" and
// "!name".
func before(domains []string, name string) bool {
	in := false
	for _, d := range domains {
		d, not := strings.CutPrefix(d, "!")
		if d != "*" && d != name && !strings.HasSuffix(name, "."+d) {
			continue
		}
		if not {
			return false
		}
		in = true
	}
	return in
}

func TestOldListsMatchAsBefore(t *testing.T) {
	names := []string{"example.com", "www.example.com", "a.b.example.com", "notexample.com", "example.com.test", "com", "nas", "x.nas", "anas",
		"bank.example.com", "a.bank.example.com", "mybank.example.com", "other.test", "xn--fa-hia.de", "1.2.test", "a_b.example.com", "10.0.0.1", "x.a-.com"}
	for _, list := range [][]string{
		nil, {"example.com"}, {"*"}, {"example.com", "!bank.example.com"}, {"!bank.example.com", "example.com"}, {"*", "!example.com"},
		{"!example.com"}, {"nas"}, {"*", "!nas"}, {"*", "!com"}, {"*", "!org", "!10.0.0.1", "!a-.com"}, {"10.0.0.1"}, {"com", "!example.com"}, {"xn--fa-hia.de", "2.test"}, {"bank.example.com", "!example.com"},
	} {
		l := Compile(list, nil)
		for _, n := range names {
			if got, want := l.Covers(n), before(list, n); got != want {
				t.Errorf("%q, %s: %v, was %v", list, n, got, want)
			}
		}
		if any := slices.ContainsFunc(list, func(d string) bool { return d[0] != '!' }); l.Any() != any {
			t.Errorf("%q: any %v", list, l.Any())
		}
		// What an older version kept is kept the same way.
		if d, r, err := Fold(list); err == nil {
			l := Compile(d, r)
			for _, n := range names {
				if l.Covers(n) != before(list, n) {
					t.Errorf("%q saved as %q %q: %s changed", list, d, r, n)
				}
			}
		}
	}
	if (*List)(nil).Any() || (*List)(nil).Covers("example.com") || Compile([]string{"*"}, nil).Covers("") {
		t.Error("no list, or no name")
	}
}

func TestRules(t *testing.T) {
	l := Compile(nil, []string{"# shops", "=exact.test", ".sub.test", "*.one.test", "**.many.test", "~nflx", `re:^img\d+\.cdn\.test$`, "plain.test # a shop", "!~bank", "!=www.plain.test", "drop:evil.test", "asn:1"})
	for name, want := range map[string]bool{
		"exact.test": true, "www.exact.test": false, "sub.test": false, "a.sub.test": true,
		"a.one.test": true, "a.b.one.test": false, "one.test": false, "a.b.many.test": true, "x.nflxvideo.net": true,
		"img12.cdn.test": true, "img.cdn.test": false, "plain.test": true, "a.plain.test": true, "www.plain.test": false,
		"mybank.plain.test": false, "evil.test": false, "other.test": false,
	} {
		if l.Covers(name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
}

func TestFold(t *testing.T) {
	for _, c := range []struct{ in, domains, rules []string }{
		{[]string{" Example.com ", "https://shop.test/cart", "! Bank.example.com.", "", "example.com"}, []string{"example.com", "shop.test", "!bank.example.com"}, nil},
		{[]string{"**", "!a.test"}, []string{"*", "!a.test"}, nil},
		// *.name is one part here, and was everything below in the older field.
		{[]string{"*.a.test", " b.test"}, nil, []string{"*.a.test", "b.test"}},
		{[]string{"b.test", "!~bank"}, nil, []string{"b.test", "!~bank"}},
		{[]string{"b.test", "# why"}, nil, []string{"b.test", "# why"}},
		{[]string{"b.test # why"}, nil, []string{"b.test # why"}},
		// Older versions refuse the first, and the router's the second.
		{[]string{"a_b.test"}, nil, []string{"a_b.test"}},
		{[]string{"nas"}, nil, []string{"nas"}},
		{nil, nil, nil},
	} {
		d, r, err := Fold(c.in)
		if err != nil || !slices.Equal(d, c.domains) || !slices.Equal(r, c.rules) {
			t.Errorf("%q: %q %q %v", c.in, d, r, err)
		}
	}
	if _, _, err := Fold(make([]string, Max+1)); err == nil {
		t.Error("too many")
	}
}

func TestRead(t *testing.T) {
	for line, want := range map[string]error{
		"drop:a.test": errAction, "drop[type=pretend]:a.test": errAction, "session:a.test": errAction, "redirect:a.test;to:b.test": errAction,
		"if:a.test;then:route:b.test": errAction, "route:a.test": errAction, "then:route:a.test": errAction, "drop:or:(a.test, b.test)": errAction, "not:a.test": errAction,
		"asn:13335": errAddress, "cidr:203.0.113.0/24": errAddress, "203.0.113.9": errAddress, "!203.0.113.0/24": errAddress, "2001:db8::1": errAddress, "ip:1.2.3.4": errAddress,
		"app:/Applications/Safari.app": errApp, "!app:name:curl": errApp, "app[tag=web]:example.com": errApp,
		"1.2.3.4:443": errAddress, "https://1.2.3.4/": errAddress,
		"!~bank,paypal": errNever, "!~*bank*": errNever, "!re:bank # mine": errNever, "!re: bank": errNever, "!**.bänk.test": errNever, "!||*.bank.test^": errNever,
		"!*": errAll, "!**": errAll, "!re:.": errAll,
		"!com": nil, "!**.com": nil, "!~net": nil, "!nas": nil,
	} {
		if _, err := Read(line); err != want {
			t.Errorf("%s: %v", line, err)
		}
	}
	for _, bad := range []string{"!", "a b", "faß.de", "/x", "re:(", "***", "a..b", "**/x", "*://*.a.test/*", "*.a.test, *.b.test",
		"!domain:bank.com", "!RE:bank", "RE:^bank", "!keyword:bank", "https//bank.com"} {
		if _, err := Read(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	for line, wide := range map[string]bool{
		"*": true, "**": true, "**.com": true, "com": true, "re:.": true, `/\.org$/`: true, "*.com": true, "~.": true,
		"example.com": false, "~nflx": false, "**.example.com": false, "nas": false, `re:(google|gstatic)`: false, "dropbox.com": false, "application.test": false, "!~bank": false,
	} {
		if l, err := Read(line); err != nil || (l.Warning == Wide) != wide {
			t.Errorf("%s: %+v %v", line, l, err)
		}
	}
}

func TestOneWord(t *testing.T) {
	for line, want := range map[string]string{"!*bank*": oneWord, "*bank*": oneWord, "*.bank": "", "**bank**": "", "a*.test": ""} {
		if l, err := Read(line); err != nil || l.Warning != want {
			t.Errorf("%s: %+v %v", line, l, err)
		}
	}
}

func TestUnreadExclusionOpensNothing(t *testing.T) {
	if l := Compile(nil, []string{"*", "! re:("}); l.Any() || l.Covers("a.test") {
		t.Error("a list whose exclusion is lost is in use")
	}
}

func TestPatternLimit(t *testing.T) {
	list := slices.Repeat([]string{"~word"}, maxPatterns+1)
	if _, _, err := Fold(list); err == nil {
		t.Error("too many patterns")
	}
	if _, _, err := Fold(slices.Concat(list[1:], slices.Repeat([]string{"nas", "=a.test", ".a.test", "a.test"}, 1000))); err != nil {
		t.Error(err)
	}
}
