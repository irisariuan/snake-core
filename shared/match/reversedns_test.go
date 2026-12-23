package match

import (
	"strings"
	"testing"
)

func TestReverseDNSOption(t *testing.T) {
	for in, want := range map[string]bool{
		"route[matchReverseDNS=true]:Example.com":                                                true,
		"route[MATCHREVERSEDNS=on;ttl=1h]:**.example.com":                                        true,
		"route[matchreversedns=0]:example.com":                                                   false,
		"route:example.com":                                                                      false,
		"if:a.example;then:route[matchreversedns=yes]:b.example":                                 true,
		"if:a.example;then:route:c.example;else:route[matchreversedns=1,share=global]:b.example": true,
	} {
		r, err := ParseRoute(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if r.ReverseDNS() != want {
			t.Errorf("%s: ReverseDNS is %v", in, !want)
		}
		if again, err := ParseRoute(r.Raw); err != nil || again.Raw != r.Raw || again.ReverseDNS() != want {
			t.Errorf("%s read again from %s: %v", in, r.Raw, err)
		}
	}
	if o, err := parseOpts("matchReverseDNS=true;ttl=1h"); err != nil || o.String() != "ttl=1h;matchreversedns=1" || o.IsZero() {
		t.Errorf("%q %v", o, err)
	}
	for in, want := range map[string]string{
		"route[matchreversedns=maybe]:a.example":                 "0 or 1",
		"route[matchreversedns=1;onlookup=1]:a.example":          "does not go with",
		"route[matchreversedns=1;ttl=-1;set=0]:a.example":        "does not go with",
		"route[matchreversedns=1;ttl=-1;set=toggle]:a.example":   "does not go with",
		"if:a.example;then:drop[matchreversedns=1]:b.example":    "route actions",
		"if:a.example;then:session[matchreversedns=1]:b.example": "",
	} {
		if _, err := ParseRoute(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
	for _, in := range []string{"drop[matchreversedns=1]:a.example", "session[matchreversedns=1]:a.example"} {
		if _, err := Parse(in); err == nil || !strings.Contains(err.Error(), "matchreversedns= is for route: rules") {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func TestPickReverse(t *testing.T) {
	r, err := ParseRoute("if:a.example;then:route:b.example;else:route[matchreversedns=1]:b.example;finally:route[matchreversedns=1]:c.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		cond bool
		name string
		want bool
	}{
		{true, "b.example", false}, // the action has no such option
		{false, "x.b.example", true},
		{true, "c.example", true},
		{false, "d.example", false},
	} {
		if got := r.PickReverse(c.cond, c.name) != nil; got != c.want {
			t.Errorf("condition %v, %s: %v", c.cond, c.name, got)
		}
	}
	if r.Pick(true, "b.example") == nil {
		t.Error("a looked up name no longer matches")
	}
}

func TestExcludes(t *testing.T) {
	s, bad := Compile([]string{"route[matchreversedns=1]:example.com", "!ok.example.com"})
	if len(bad) > 0 {
		t.Fatal(bad)
	}
	if !s.ReverseDNS() || !s.Excludes("x.example.com", "ok.example.com") || s.Excludes("x.example.com") {
		t.Error("wrong")
	}
	if n := len(ReverseSteps(s.Steps, "x.example.com")); n != 1 {
		t.Errorf("%d steps for a name of the rule", n)
	}
	if n := len(ReverseSteps(s.Steps, "other.example")); n != 0 {
		t.Errorf("%d steps for another name", n)
	}
}
