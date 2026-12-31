package match

import (
	"slices"
	"strings"
	"testing"
)

func TestGroups(t *testing.T) {
	for rule, want := range map[string]struct{ yes, no string }{
		"(a.com|b.com)":                     {"a.com x.a.com b.com", "c.com xa.com"},
		"( A.com | https://b.com/x )":       {"a.com b.com", "c.com"},
		"https://(a.com|b.com)/x":           {"a.com b.com", "c.com"},
		"=(a|b).com":                        {"a.com b.com", "x.a.com c.com"},
		".(a|b).com":                        {"x.a.com", "a.com"},
		"(=a.com|*.b.com|~word)":            {"a.com x.b.com wordy.net", "x.a.com b.com"},
		"~(ads|track)":                      {"myads.net track.net", "a.com"},
		"**.(a|b).(c|d).com":                {"x.a.c.com x.b.d.com", "a.c.com x.a.b.com"},
		"drop:(a.com|b.com)":                {"a.com b.com", "c.com"},
		"drop:=(a|b).com":                   {"a.com", "x.a.com"},
		"drop:or:(c.com, (a|b).com)":        {"a.com b.com c.com", "d.com"},
		"drop:((a.com|b.com), not:x.a.com)": {"a.com b.com", "x.a.com c.com"},
		"session:(a.com|b.com)":             {"a.com b.com", "c.com"},
		"redirect:(a.com|b.com);to:c.com":   {"a.com b.com", "c.com"},
	} {
		p, err := Parse(rule)
		if err != nil || p.Mistake() != "" {
			t.Errorf("%s: %v %s", rule, err, p.Mistake())
			continue
		}
		if q, err := Parse(p.Raw); err != nil || q.Raw != p.Raw {
			t.Errorf("%s: written %q, then %q %v", rule, p.Raw, q.Raw, err)
		}
		for _, n := range strings.Fields(want.yes) {
			if !p.Match(n) {
				t.Errorf("%s does not have %s", rule, n)
			}
		}
		for _, n := range strings.Fields(want.no) {
			if p.Match(n) {
				t.Errorf("%s has %s", rule, n)
			}
		}
	}
	for _, rule := range []string{"(a.com|)", "(|a.com)", "(a.com|b)", "((a.com|b.com)|c.com)", "(a.com|1.2.3.4)", "(a.com|!b.com)", "(a.com|drop:b.com)", "(a.com|/x/)", "(a.com|b.com", "a.com|b.com",
		"drop:(a.com|b.com", "or:(a.com|b.com)", "drop:or:(a.com|b.com)", "redirect:(a.com|=c.com);to:c.com", "drop:or:(*.(a|).com, b.com)", "=" + strings.Repeat("(a|b)", 7) + ".com"} {
		if p, err := Parse(rule); err == nil && p.Mistake() == "" {
			t.Errorf("%s was taken: %+v", rule, p)
		}
	}
	// Loaded before there were groups, as a pattern for no name.
	if p, err := Parse("*.(a|).com"); err != nil || p.Mistake() == "" || p.Match("x.a.com") {
		t.Errorf("%+v %v", p, err)
	}
	// Not a group.
	for rule, name := range map[string]string{`/^(a|b)\.com$/`: "a.com", `re:^(a|b)\.com$`: "b.com", `drop:(/^a|^b/)`: "b.com", `drop:(/(a|b)\.com/, not:c.com)`: "a.com"} {
		if p, err := Parse(rule); err != nil || !p.Match(name) {
			t.Errorf("%s: %+v %v", rule, p, err)
		}
	}
}

func TestGroupsInASet(t *testing.T) {
	s, errs := Compile([]string{"(a.com|b.com)", "!(x|y).a.com", "drop:(c.com|d.com)", "if:(e|f).com;then:route:(g|h).com", "drop:(i.com|", "j.com)"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for name, want := range map[string]string{"a.com": "(a.com|b.com)", "z.b.com": "(a.com|b.com)", "x.a.com": "", "d.com": "drop:(c.com|d.com)", "h.com": "if:(e|f).com;then:route:(g|h).com", "j.com": "drop:(i.com|\nj.com)"} {
		if r := s.MatchAny(name); r.Rule != want {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if len(s.Routes[0].If.All()) != 2 {
		t.Errorf("%+v", s.Routes[0].If)
	}
	if b := s.Bases(); !slices.Equal(b, []string{"a.com", "b.com", "e.com", "f.com", "g.com", "h.com"}) {
		t.Errorf("bases %q", b)
	}
	plain, _ := Compile([]string{"(a.com|b.com)", "drop:(c.com|d.com)"})
	if n := plain.NativeSuffixes(); !slices.Equal(n, []string{"a.com", "b.com"}) || plain.NeedsInspector() {
		t.Errorf("native %q", n)
	}
	if n := plain.DropSuffixes(false, false, false); !slices.Equal(n, []string{"c.com", "d.com"}) {
		t.Errorf("dropped %q", n)
	}
	if x, _ := Compile([]string{"(a.com|=b.com)"}); !x.NeedsInspector() {
		t.Error("an exact name was given to dnsmasq")
	}
	for rule, want := range map[string]int{"drop:(*.a.com|b.com)": 2, "drop:*.(a|b|c).com": 3, "drop:((a|b).*.com, *.c.com, d.com)": 3, "drop:(a.com|b.com)": 0, `drop:(/(a|b)*/, *.c.com)`: 2} {
		if n := Patterns(rule); n != want {
			t.Errorf("%s: %d patterns, want %d", rule, n, want)
		}
	}
}

// Such lines loaded before there were groups, and matched nothing.
func TestOldPatternsInExpressions(t *testing.T) {
	for _, rule := range []string{"drop:(~ads|tracker)", "drop:(*.a.com|b)", "drop:or:(x.test, (*.a.com|b))"} {
		p, err := Parse(rule)
		if err != nil || p.Mistake() == "" {
			t.Errorf("%s: %v, mistake %q", rule, err, p.Mistake())
		}
		if p.Match("tracker") || p.Match("ads.test") || p.Match("b.a.com") {
			t.Errorf("%s matches", rule)
		}
	}
	for rule, name := range map[string]string{"drop:(a.com/*|b)": "a.com", "drop:(a.com/x|b)": "a.com", "drop:(a.com:80|b)": "a.com", "drop:and:(~cdn, not:(a.com/*|b))": "cdn.b.com"} {
		p, err := Parse(rule)
		if err != nil || p.Mistake() == "" || !p.Match(name) || p.Match("cdn.a.com") != !strings.Contains(rule, "not:") {
			t.Errorf("%s: %v, mistake %q", rule, err, p.Mistake())
		}
	}
	rule := "if:(~a|b);then:route:c.com"
	if r, err := ParseRoute(rule); err != nil || r.Mistake() == "" || MistakeIn(rule) == "" {
		t.Error(r, err)
	}
	for _, rule := range []string{"drop:(~ads|b.com)", "if:(~a|b.com);then:route:c.com", "a.com"} {
		if m := MistakeIn(rule); m != "" {
			t.Errorf("%s: %s", rule, m)
		}
	}
}

func TestGroupSizes(t *testing.T) {
	ten := "(a|b|c|d|e|f|g|h|i|j)"
	for rule, want := range map[string]int{
		"a.com": 1, "(a.com|b.com)": 2, "*.(a.com|b.com)": 2, "re:(a|b)": 1, "drop:or:(" + ten + ".x.com, " + ten + ten + ".y.com)": 110,
		"route:or:(*.a.com, b.com)": 1, "drop:/(a|b)/": 1, "/(a|b)/": 1, "drop:(a.com|b.com)": 2,
		"app:(name:curl):re:(a|b)": 1, "app:(or:(name:a, name:b)):re:(a|b)": 1, "app: (path:/Program Files (x86)/a.exe):re:(a|b)": 1, "drop(pretend):re:(a|b)": 1, "app:(name:curl):drop:/(a|b)/": 1, "app:(name:curl):(a.com|b.com)": 2, "if:/x/;then:route:(a.com|b.com)": 3, "if:/(x|y)/;then:route:a.com": 1,
		"!/(a|b)/": 1, "!re:(a|b)": 1, "drop:re:(a|b)": 1, "drop[blockdns=1]:re:(a|b)": 1, "session:/(a|b)/": 1, "drop[blockdns=1]:(a.com|b.com)": 2,
	} {
		if n := Size(rule); n != want {
			t.Errorf("%s: %d, want %d", rule, n, want)
		}
	}
	many := make([]string, 11)
	for i := range many {
		many[i] = ten + ten + ".x.com"
	}
	if _, err := Parse("drop:or:(" + strings.Join(many[:10], ",") + ")"); err != nil {
		t.Error(err)
	}
	if _, err := Parse("drop:or:(" + strings.Join(many, ",") + ")"); err == nil {
		t.Error("too many names were taken")
	}
}
