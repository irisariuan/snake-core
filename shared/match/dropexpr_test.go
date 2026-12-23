package match

import (
	"slices"
	"strings"
	"testing"
)

func TestDropExpr(t *testing.T) {
	for _, tc := range []struct {
		rules string
		names string // the name asked for and its aliases
		drop  bool
	}{
		{"drop:or:(ads.example, =track.example)", "x.ads.example", true},
		{"drop:or:(ads.example, =track.example)", "track.example", true},
		{"drop:or:(ads.example, =track.example)", "x.track.example", false},
		{"drop:or:(ads.example, .sub.example)", "sub.example", false},
		{"drop:or:(ads.example, or:(~track, b.example))", "x.b.example", true},
		{"drop:or:(ads.example, or:(~track, b.example))", "my-track.example", true},
		{"drop:or:(ads.example, b.example)", "www.example c.ads.example", true},
		{"drop:(~ads, not:ok.example)", "ads.example", true},
		{"drop:and:(~ads, not:ok.example)", "ads.ok.example", false},
		// What not: excepts is excepted by all the names of the answer.
		{"drop:and:(~ads, not:ok.example)", "ok.example ads.cdn.example", false},
		{"drop:and:(~ads, not:ok.example)", "x.example ads.cdn.example", true},
		{"drop:not:ok.example", "ok.example cdn.example", false},
		{"drop:and:(~aa, not:not:~bb)", "aa.example bb.example", false},
		{"drop[ttl=10m]:and:(~ads, not:ok.example)", "ok.example ads.cdn.example", false},
		// Before the rules that route, after exclusions.
		{"route:ads.example\nads.example\nsession:ads.example\ndrop:or:(ads.example, b.example)", "ads.example", true},
		{"drop:or:(ads.example, b.example)\n!=ok.ads.example", "ok.ads.example", false},
		{"drop:or:(\n  ads.example, # one\n\n  b.example\n)\nb.example.org", "b.example", true},
	} {
		s, errs := Compile(strings.Split(tc.rules, "\n"))
		if len(errs) > 0 {
			t.Fatalf("%q: %v", tc.rules, errs)
		}
		names := strings.Fields(tc.names)
		if r := s.MatchAny(names...); r.Drop != tc.drop || r.Matched && !tc.drop {
			t.Errorf("%q %s: %+v", tc.rules, tc.names, r)
		}
		// One name alone: the index and the plain walk agree.
		for _, p := range s.Drop {
			for _, n := range names {
				x := newIndex([]Pattern{p})
				if got := x.first(n) == 0; got != p.Match(n) {
					t.Errorf("%q %s: index %v", tc.rules, n, got)
				}
			}
		}
	}
}

func TestDropExprText(t *testing.T) {
	for in, want := range map[string]string{
		"DROP: or:(A.example, b.example) # c":                       "drop:or:(A.example, b.example)",
		"drop[blockDNS=true;type=pretend]:OR:(a.example,b.example)": "drop[type=pretend;blockdns=1]:OR:(a.example,b.example)",
		"drop:or:(\n  a.example, # x\n# y\n  b.example\n)":          "drop:or:(\n  a.example,\n  b.example\n)",
	} {
		p, err := Parse(in)
		if err != nil || p.Raw != want || !p.Drop || p.Kind != Expression || !p.Opts.Plain() {
			t.Errorf("%q: %+v %v", in, p, err)
		}
		if again, err := Parse(p.Raw); err != nil || again.Raw != p.Raw {
			t.Errorf("%q: again %q %v", in, again.Raw, err)
		}
	}
	for in, want := range map[string]string{
		"drop:or:(a.example":                       "expected , or )",
		"drop:or:(\na.example b.example\n)":        "expected , or )",
		"drop:or:a.example":                        "or: needs (",
		"drop:or:(a.example, b.example);":          "at the end",
		"drop:or:(a.example, com)":                 "top-level",
		"drop:or:(a.example, asn:1)":               "about names",
		"drop:or:(a.example, 192.0.2.1)":           "about names",
		"drop:or:(a.example, 192.0.2.0/24)":        "about names",
		"drop:or:(a.example, drop:b.example)":      "only domain rules",
		"drop:or:()":                               "expected a domain rule",
		"drop:or(a.example, b.example)":            "missing after or",
		"drop:not (a.example)":                     "missing after not",
		"drop:example.com (ads)":                   "invalid domain",
		"drop:or:(2001:db8::1, a.example)":         "about names",
		"drop:or:(a.example, ::1/128)":             "about names",
		"drop:a.example, b.example":                "need or:",
		"!drop:or:(a.example, b.example)":          "cannot be combined",
		"or:(a.example, b.example)":                "go after drop: or route:",
		"!not:a.example":                           "go after drop: or route:",
		"session:or:(a.example, b.example)":        "go after drop: or route:",
		"drop[ttl=x]:or:(a.example, b.example)":    "ttl",
		"drop[blockdns=1;ttl=9m]:or:(a.b, c.d)":    "does not go with",
		"if:a.example;then:route:or:(b.c, cidr:1)": "about names",
	} {
		_, errs := Compile([]string{in})
		if len(errs) != 1 || !strings.Contains(errs[0].Error, want) {
			t.Errorf("%q: %v, want %q", in, errs, want)
		}
		// The router normalizes rules before it checks them.
		if _, again := Compile([]string{Normalize(in)}); len(again) != 1 || len(errs) == 1 && again[0].Error != errs[0].Error {
			t.Errorf("%q: normalized %v, not %v", in, again, errs)
		}
	}
}

func TestDropExprSets(t *testing.T) {
	s := MustCompile([]string{"drop:or:(a.example, or:(b.example, c.example))"})
	if got := s.DropSuffixes(false, false, false); !slices.Equal(got, []string{"a.example", "b.example", "c.example"}) || s.NeedsInspector() {
		t.Errorf("all plain: %v %v", got, s.NeedsInspector())
	}
	s = MustCompile([]string{"drop[type=pretend]:or:(a.example, ~x, and:(b.example, ~y))"})
	if got := s.DropSuffixes(false, true, false); !slices.Equal(got, []string{"a.example"}) || !s.NeedsInspector() || s.DropSuffixes(false, false, false) != nil {
		t.Errorf("mixed: %v", got)
	}
	s = MustCompile([]string{"drop[blockdns=1]:and:(~ads, not:ok.example)"})
	if _, no := s.BlocksLookup("ads.example", nil); !no || !s.BlocksDNS() || !s.HasDrops() || !s.Empty() {
		t.Error("the lookup is not refused")
	}
	if _, no := s.BlocksLookup("ads.ok.example", nil); no {
		t.Error("the lookup of an excepted name is refused")
	}
}

// The router gives StepsOf the name that matched, the name asked for and
// all names of the answer.
func TestStepsOf(t *testing.T) {
	s := MustCompile([]string{"route:cdn.example", "drop[ttl=10m]:and:(~ads, not:ok.example)"})
	names := []string{"www.example", "ok.example", "ads.cdn.example"}
	r := s.MatchAny(names...)
	if got := s.StepsOf(r.Names, r.Name, names[0]); len(got) != 1 || got[0].Route == nil || len(s.StepsFor("ads.cdn.example")) != 2 {
		t.Errorf("%+v: %+v", r, got)
	}
}

func TestDropExprKeyword(t *testing.T) {
	if _, err := Parse("drop:or:(~1.2.3.4, a.example)"); err != nil {
		t.Error(err)
	}
}

func TestGroupDropExpr(t *testing.T) {
	got := Lines([]string{"drop:or:(a.example,", "b.example)", "then:c.example", "drop:re:^(x", `drop:or:(/a\\/, x.example)`, "y.example", "! Drop: (old", "drop:(d.example)", "; e"})
	want := []string{"drop:or:(a.example,\nb.example)", "then:c.example", "drop:re:^(x", `drop:or:(/a\\/, x.example)`, "y.example", "! Drop: (old", "drop:(d.example)", "; e"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func BenchmarkDropOr(b *testing.B) {
	var names []string
	for i := range 5000 {
		names = append(names, "ads"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+".example")
	}
	list := strings.Join(names, ", ")
	var chain []string
	for i := range 16 {
		chain = append(chain, "ads"+string(rune('a'+i))+".some.cdn.example")
	}
	for name, rule := range map[string]string{
		"plain": "drop:or:(" + list + ")", "mixed": "drop:or:(~zzz, " + list + ")", "not": "drop:and:(~ads, not:or:(~cdn, " + list + "))",
	} {
		s := MustCompile([]string{rule})
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				s.MatchAny(chain...)
			}
		})
	}
	b.Run("lines", func(b *testing.B) {
		lines := append(append([]string{"drop:or:("}, strings.Split(list, " ")...), ")")
		for b.Loop() {
			Compile(lines)
		}
	})
}

// Between the parts of a list a line's end stands for a comma left out: the
// names of two lines never become one.
func TestLineEndsList(t *testing.T) {
	for _, in := range []string{
		"route:or:(\na.example\nb.example\n)",
		"route:or:(a.example # one\n\n  b.example\n)",
		"route:or:\n(\na.example\n, b.example)",
		"if:or:(\na.example\nb.example\n)\nthen:route:or:(\na.example\nb.example\n)\nelse:drop:c.example",
		"drop:or:(\na.example\nb.example\n)",
	} {
		s, errs := Compile([]string{in})
		if len(errs) != 0 {
			t.Errorf("%q: %v", in, errs)
			continue
		}
		for _, name := range []string{"a.example", "b.example"} {
			if len(s.StepsOf([]string{name}, name)) == 0 && !s.MatchAny(name).Drop {
				t.Errorf("%q: nothing for %s", in, name)
			}
		}
	}
	for in, want := range map[string]string{
		"or:(\na.example\nor:(\nb.example\n)\nnot:\nc.example\n/x(/\n~d)": "or:(a.example,or:(b.example),not:c.example,/x(/,~d)",
		"if:a.example\nthen:route:b.example;\nelse:route:c.example":       "if:a.example;then:route:b.example;else:route:c.example",
	} {
		if got := joinLines(in); got != want {
			t.Errorf("%q: %q, not %q", in, got, want)
		}
	}
}

// Older versions read the names of two lines as one. A saved rule that is
// right only that way still loads, and says what is wrong.
func TestGluedLines(t *testing.T) {
	for _, in := range []string{
		"route:or:(\na.example\nasn:5\n)",
		"route:or:(\na.example\nlocalhost\n)",
		"route:or:(\na.\nexample\n)",
		"if:or:(\na.example\n-b.example\n)\nthen:route:c.example",
		"route:or:(\na.example\nlocalhost\n);if:c.example",
	} {
		s, errs := Compile([]string{in})
		if len(errs) != 0 || len(s.Routes) != 1 {
			t.Errorf("%q: %v", in, errs)
			continue
		}
		if r := s.Routes[0]; r.Glued == "" && !IsLegacyRoute(in) {
			t.Errorf("%q: no word about the mistake", in)
		}
	}
	if r, err := ParseRoute("route:or:(\na.example\nb.example\n)"); err != nil || r.Glued != "" {
		t.Errorf("%+v %v", r, err)
	}
	if _, err := ParseRoute("route:or:(\na.example b.example\n)"); err == nil {
		t.Error("two names on one line")
	}
	for in, ok := range map[string]bool{"drop:and:(~ads,\u00a0not:ok.example)": true, "drop:or:(a.example,\u00a0!b.example)": false} {
		if _, err := Parse(in); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// A comment can follow a /regex/ on a line of an expression, and a # in a
// /regex/ starts none.
func TestCommentAfterRegex(t *testing.T) {
	for in, want := range map[string]string{
		"drop:or:(\n/^ads\\/x\\(/, # why (\nb.example\n)":     "drop:or:(\n/^ads\\/x\\(/,\nb.example\n)",
		"route:or:(\n  /^ads/ # why )\n  b.example # so\n)":   "route:or:(\n  /^ads/\n  b.example\n)",
		"if:/^ads/ # why\nthen:route:b.example":               "if:/^ads/\nthen:route:b.example",
		"drop:or:(/a #\\(b/, ~c) # why":                       "drop:or:(/a #\\(b/, ~c)",
		"drop:or:(\n\t# ads :)\nb.example\n\u00a0# ads :(\n)": "drop:or:(\nb.example\n)",
		"route:a.example:/p # /(":                             "route:a.example:/p",
		"route[ttl=5m]:/x # y/ # /z":                          "route[ttl=5m]:/x # y/",
		"route:or:(~a, # /x\n/b/ # c/\n)":                     "route:or:(~a,\n/b/\n)",
	} {
		if g := Group(strings.Split(in, "\n")); len(g) != 1 {
			t.Errorf("%q: %d rules", in, len(g))
		}
		if _, errs := Compile([]string{in}); len(errs) != 0 {
			t.Errorf("%q: %v", in, errs)
		}
		if got := Normalize(in); got != want || Normalize(got) != got {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestPatterns(t *testing.T) {
	for rule, want := range map[string]int{
		"drop:or:(*.a.example, b?.c*.example,\n**.d.example, # /\n/x.*(a*)\\/*/, e.example)": 4,
		"route:/a*,b*/": 1,
		"if:~a;then:drop[ttl=5m]:not:*.a.example": 1,
		"drop:or:(a.example:/x, *.b.example)":     1,
	} {
		if n := Patterns(rule); n != want {
			t.Errorf("%q: %d", rule, n)
		}
	}
}
