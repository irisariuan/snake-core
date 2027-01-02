package config

import (
	hiss "github.com/irisariuan/snake-hiss"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-hiss/interception"
)

func oneText(t *testing.T, text string, lists ...string) (*Config, Policy) {
	t.Helper()
	c := Default()
	c.MITM.On = true
	p := Policy{ID: 1, UID: "u", Name: "p", Enabled: true, Action: ActionDirect, Domains: strings.Split(text, "\n")}
	for i, l := range lists {
		name := string(rune('a' + i))
		c.RuleLists = append(c.RuleLists, RuleList{Name: name, Domains: strings.Split(l, "\n")})
		p.Lists = append(p.Lists, name)
	}
	c.Policies = []Policy{p}
	if err := c.Validate(); err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return c, c.Policies[0]
}

func opens(t *testing.T, c *Config, id int, site string) bool {
	t.Helper()
	x, ok := c.Intercepts()[id]
	if !ok {
		return false
	}
	d, errs := interception.CompileAll(x.Hiss, x.Rules)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return d.Opens(interception.Conn{Site: site, Policy: id})
}

const block = "\n@place mitm {\n  *\n  !no.a.example\n}"

// The MITM rules of a policy stand in its text and in its lists.
func TestOneText(t *testing.T) {
	c, p := oneText(t, "@rules 2.1\na.example"+block, "@rules 2.1\nb.example\n@place mitm {\n  c.example -> record\n}", "d.example", "@rules 2\ne.example")
	for site, want := range map[string]bool{"a.example": true, "no.a.example": false, "b.example": true, "c.example": true, "d.example": true, "e.example": true, "x.example": false} {
		if got := opens(t, c, 1, site); got != want {
			t.Errorf("%s: opened %v, want %v", site, got, want)
		}
	}
	if !c.HasTab(p) || len(c.TabTexts(p)) != 2 || p.TakesNothing() {
		t.Errorf("%q", c.TabTexts(p))
	}
	// A policy in version 2 has those of such a list too, beside its tab.
	c, p = oneText(t, "@rules 2\na.example", "@rules 2.1\n@place mitm\nc.example")
	p.MITM = []string{"@rules 2", "a.example"}
	c.Policies[0] = p
	if err := c.Validate(); err != nil || !opens(t, c, 1, "a.example") || !opens(t, c, 1, "c.example") {
		t.Error(err, c.TabTexts(p))
	}
	// A router opens what its policies say itself.
	c, p = oneText(t, "@rules 2.1\na.example"+block)
	p.From = &Origin{}
	if c.HasTab(p) {
		t.Error("of a router's policy")
	}
	// Only MITM rules: it takes no traffic, and they are for what no policy takes.
	if _, p = oneText(t, "@rules 2.1"+block); !p.TakesNothing() {
		t.Error("takes something")
	}
	if _, p = oneText(t, "@rules 2.1\na.example"+block); p.TakesNothing() {
		t.Error("takes nothing")
	}
}

// While new ones wait, the whole text from before decides what is opened.
func TestOneTextWaits(t *testing.T) {
	was, old := oneText(t, "@rules 2.1\nconst here = (a.example|b.example)\n$here"+block)
	a, ok := was.Agree(old)
	if !ok {
		t.Fatal("no MITM rules")
	}
	c, p := oneText(t, "@rules 2.1\nconst here = (a.example|new.example)\n$here"+block)
	if c.SameTab(p, was, old) {
		t.Error("a const changes what * has")
	}
	p.MITMHeld, p.MITMAgreed = true, &a
	c.Policies[0] = p
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for site, want := range map[string]bool{"a.example": true, "b.example": true, "new.example": false} {
		if got := opens(t, c, 1, site); got != want {
			t.Errorf("%s: opened %v, want %v", site, got, want)
		}
	}
	c.Policies[0].MITMAgreed = nil
	if opens(t, c, 1, "a.example") {
		t.Error("opened with nothing agreed to")
	}
}

// What a policy goes on with while it waits is not for more sites, when one of its lists
// gets some.
func TestWaitsAndTakesMore(t *testing.T) {
	was := &Config{RuleLists: []RuleList{{Name: "l", Domains: []string{"a.example"}}}}
	p := Policy{Name: "p", Lists: []string{"l"}, Domains: []string{"@rules 2.1", "@place mitm {", "**", "}"}}
	a, ok := was.Agree(p)
	if !ok {
		t.Fatal("no MITM rules in version 2.1")
	}
	p.MITMHeld, p.MITMAgreed = true, &a
	was.Policies = []Policy{p}
	same := p
	was.HoldTab(&same, was, p)
	if same.MITMAgreed == nil {
		t.Error("nothing changed, and it does not go on")
	}
	now := &Config{RuleLists: []RuleList{{Name: "l", Domains: []string{"a.example", "bank.example"}}}}
	now.HoldTab(&p, was, was.Policies[0])
	if !p.MITMHeld || p.MITMAgreed != nil || was.Policies[0].MITMAgreed == nil {
		t.Errorf("goes on for more sites: %+v", p.MITMAgreed)
	}
}

// "*" has no sites where the policy's rules are not used, also while others wait.
func TestOneTextUnusedRules(t *testing.T) {
	was, old := oneText(t, "@rules 2.1\nbank.example\n@place mitm {\n  *\n  a.example\n}")
	old.AllTraffic = true
	was.Policies[0] = old
	a, _ := was.Agree(old)
	p := old
	p.MITMHeld, p.MITMAgreed = true, &a
	c := *was
	c.Policies = []Policy{p}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*Config{was, &c} {
		if opens(t, c, 1, "bank.example") || !opens(t, c, 1, "a.example") {
			t.Errorf("waits %v: bank.example is opened", c.Policies[0].MITMHeld)
		}
	}
}

// A policy and its lists that have only MITM rules take no traffic.
func TestTakesNothing(t *testing.T) {
	const tab = "@rules 2.1\n@place mitm\na.example"
	for _, x := range []struct {
		own, list string
		want      bool
	}{{"@rules 2.1" + block, tab, true}, {"@rules 2.1", tab, true}, {"@rules 2.1\n# a -> b", tab, true}, {"@rules 2.1", "@rules 2.1\nb.example", false}, {"@rules 2.1", "b.example", false}, {"@rules 2.1\nb.example", tab, false}} {
		if c, p := oneText(t, x.own, x.list); c.TakesNothing(p) != x.want {
			t.Errorf("%q %q: %v", x.own, x.list, !x.want)
		}
	}
}

// What the person is asked about again.
func TestTabMark(t *testing.T) {
	const star, one = "\n@place mitm {\n  *\n}", "\n@place mitm {\n  c.example -> record\n}"
	for _, x := range []struct {
		was, now string
		same     bool
	}{
		{"a.example" + star, "# a word\na.example" + star, true},
		{"a.example" + star, "a.example\nb.example" + star, false},
		{"a.example" + one, "a.example\nb.example" + one, true},
		{"a.example" + one, "a.example" + star, false},
		{"const r = c.example\na.example\n@place mitm {\n  $r -> record\n}", "a.example" + one, true},
		{"const r = d.example\na.example\n@place mitm {\n  $r -> record\n}", "a.example" + one, false},
		{"var v = false\na.example\n@place mitm {\n  c.example and $v -> drop\n}", "var v = true\na.example\n@place mitm {\n  c.example and $v -> drop\n}", false},
		{"var v = false\na.example\n@place mitm {\n  c.example and $v -> drop\n}", "var v = false\na.example\na.example -> set($v, true)\n@place mitm {\n  c.example and $v -> drop\n}", false},
		{"@place policy {\n  a.example\n}\n@place mitm {\n  local var v = \"x\"\n  c.example -> replace(\"a\", \"$v\")\n}", "@place policy {\n  a.example\n}\n@place mitm {\n  local var v = \"y\"\n  c.example -> replace(\"a\", \"$v\")\n}", false},
		{"var home = \"off\"\nvar other = \"off\"\na.example -> set($other, $home)\nbank.example and $other == \"on\" -> route\n@place mitm {\n  ** -> record\n}", "var home = \"on\"\nvar other = \"off\"\na.example -> set($other, $home)\nbank.example and $other == \"on\" -> route\n@place mitm {\n  ** -> record\n}", false},
		{"var home = \"off\"\nvar other = \"off\"\na.example -> set($other, $home)\nbank.example and $other == \"on\" -> route\n@place mitm {\n  c.example -> record\n}", "var home = \"on\"\nvar other = \"off\"\na.example -> set($other, $home)\nbank.example and $other == \"on\" -> route\n@place mitm {\n  c.example -> record\n}", true},
		{"a.example\n@place mitm {\n  a.example/ads -> drop\n}", "a.example\nb.example\n@place mitm {\n  a.example/ads -> drop\n}", true},
		{"a.example\n@place mitm {\n  ** -> record\n}", "a.example\nb.example\n@place mitm {\n  ** -> record\n}", false},
		{"a.example\n@place mitm {\n  cdn-?.example\n}", "bank.example\n@place mitm {\n  cdn-?.example\n}", false},
		{"a.example\n@place mitm {\n  bank.example and *\n}", "bank.example\n@place mitm {\n  bank.example and *\n}", false},
		{"a.example\n@place mitm {\n  bank.example\n  !*\n}", "b.example\n@place mitm {\n  bank.example\n  !*\n}", false},
	} {
		was, old := oneText(t, "@rules 2.1\n"+x.was)
		c, p := oneText(t, "@rules 2.1\n"+x.now)
		if got := c.SameTab(p, was, old); got != x.same {
			t.Errorf("%s\n->\n%s\nsame %v", x.was, x.now, got)
		}
	}
	// The same rules in version 2.
	was, old := oneText(t, "@rules 2\na.example")
	old.MITM = []string{"@rules 2", "c.example -> record"}
	c, p := oneText(t, "@rules 2.1\na.example"+one)
	if !c.SameTab(p, was, old) {
		t.Error("upgraded")
	}
	// The order of lines.
	const head, two = "@rules 2.1\na.example\n@place mitm {\n", "c.example -> replace(\"a\", \"b\")\nc.example -> replace(\"b\", \"c\")\n"
	const other = "c.example -> replace(\"b\", \"c\")\nc.example -> replace(\"a\", \"b\")\n"
	tab := func(version int, lines string) (*Config, Policy) {
		if version == 2 {
			c, p := oneText(t, "@rules 2\na.example")
			p.MITM = strings.Split("@rules 2\n"+lines, "\n")
			return c, p
		}
		return oneText(t, head+lines+"}")
	}
	for _, x := range []struct {
		version  int
		was, now string
		same     bool
	}{
		{21, two, "sequence {\n" + two + "}\n", false},
		{21, "sequence {\n" + two + "}\n", two, false},
		{21, "sequence {\n" + two + "}\n", "sequence {\n" + other + "}\n", false},
		{21, "sequence {\n" + two + "}\n", "# a word\nsequence {\n\n" + two + "}\n", true},
		{21, "c.example -> record\n", "sequence {\nc.example -> record\n}\n", true},
		{21, "sequence {\n" + two + "}\nsequence {\n" + strings.ReplaceAll(two, "c.ex", "d.ex") + "}\n", "sequence {\n" + two + strings.ReplaceAll(two, "c.ex", "d.ex") + "}\n", false},
		{2, two, two, false},
		{2, two, "sequence {\n" + two + "}\n", true},
		{2, "c.example -> record\nd.example -> drop\n", "c.example -> record\nd.example -> drop\n", true},
	} {
		was, old := tab(x.version, x.was)
		c, p := tab(21, x.now)
		if got := c.SameTab(p, was, old); got != x.same {
			t.Errorf("%d\n%s->\n%ssame %v", x.version, x.was, x.now, got)
		}
	}
	// A variable of the MITM rules says nothing of which connections the policy takes.
	before, b := oneText(t, "@rules 2.1\nvar home = \"x\"\na.example\n@place mitm {\n  ** -> replace(\"a\", \"$home\")\n}")
	after, a := oneText(t, "@rules 2.1\nvar home = \"y\"\na.example\n@place mitm {\n  ** -> replace(\"a\", \"$home\")\n}")
	if after.SameTab(a, before, b) || after.Traffic(a) != before.Traffic(b) {
		t.Error("the value of a variable of the MITM rules")
	}
	// What Upgrade makes of these asks for nothing. (Of some other policies it does: where
	// it says in more words who wins among the rules for connections.)
	for _, x := range [][2]string{
		{"@rules 2\na.example", "@rules 2\n" + two},
		{"@rules 2\na.example", "@rules 2\nvar home = \"q\"\nc.example -> replace(\"a\", \"$home\")"},
		{"@rules 2\na.example", "@rules 2\nvar home = false\nc.example -> set($home, true)\nc.example and $home -> record"},
		{"@rules 2\na.example", "@rules 2\n" + two + "c.example/ads -> drop\nc.example -> record\n"},
		{"@rules 2\nvar v = false\na.example -> set($v, true)\na.example -> set($v, false)", "@rules 2\n** -> record"},
	} {
		was, old := oneText(t, x[0])
		old.MITM = strings.Split(x[1], "\n")
		up := hiss.Upgrade(x[0], x[1])
		c, p := oneText(t, up.Text)
		if !c.SameTab(p, was, old) {
			t.Errorf("%s\n%s\n->\n%s\nasks", x[0], x[1], up.Text)
		}
	}
	if c, p := oneText(t, "@rules 2.1\na.example"); c.TabMark(p) != "" || c.HasTab(p) {
		t.Error("no MITM rules")
	}
}

// Rules of two lists that contradict each other, and mistakes.
func TestOneTextWrong(t *testing.T) {
	c := Default()
	for text, want := range map[string]string{
		"@rules 2.1\na.example\n@place mitm {\n  a.example -> dorp\n}":          "line 4",
		"@rules 2.1\na.example\n@place mitm {\n  app(\"/(/\") and a.example\n}": "",
	} {
		c.Policies = []Policy{{ID: 1, Name: "p", Action: ActionDirect, Domains: strings.Split(text, "\n")}}
		if err := c.Validate(); want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", text, err)
		}
		if want != "" {
			if err := c.ValidateAfter(c); err != nil {
				t.Errorf("%s: saved already: %v", text, err)
			}
			if x := c.Intercepts()[1]; len(x.Hiss) > 0 && c.TabError(c.Policies[0]) == nil {
				t.Errorf("%s: no mistake told", text)
			}
		}
	}
	if got := TabExtensions(strings.Split("@rules 2.1\na.example\n@place mitm {\n  a.example -> run(\"Kids\")\n}", "\n")); !slices.Equal(got, []string{"Kids"}) {
		t.Errorf("%q", got)
	}
}
