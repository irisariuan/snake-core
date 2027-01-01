package daemon

import (
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/follow"
)

// The extensions that a router's rules name come along, under a name that is
// free here, and go again with the rules.
func TestFollowedExtensions(t *testing.T) {
	const code, mine = "function connection(c) { return true }", "function connection(c) { return false }"
	theirs := func() follow.Policies {
		ps := routerPolicies()
		ps.Policies[0].Domains = []string{"anime.example", "extension[onfail=block]:Guard;is:tv # why", "extension:gone"}
		ps.Policies[1].Domains = []string{"extension:guard"}
		ps.Extensions = []follow.Extension{{Name: "Guard", Code: code}}
		return ps
	}
	start := followConfig()
	start.Extensions = []config.Extension{{Name: "guard", Code: mine}, {Name: "Gone", Code: mine}}
	c, m := fitted(t, start, map[string]*followed{testRouter: {Policies: theirs()}})
	anime, both := policyNamed(t, c, "Anime"), policyNamed(t, c, "Both")
	if want := []string{"anime.example", "extension[onfail=block]:Guard-2;is:tv # why", "extension:gone-2"}; !slices.Equal(anime.Domains, want) || !slices.Equal(both.Domains, []string{"extension:Guard-2"}) {
		t.Errorf("rules %q, %q", anime.Domains, both.Domains)
	}
	if len(c.Extensions) != 3 || c.Extensions[0].Code != mine || c.Extensions[0].From != nil {
		t.Fatalf("%+v", c.Extensions)
	}
	if e := c.Extensions[2]; e.Name != "Guard-2" || e.Code != code || e.From == nil || *e.From != (config.Origin{Router: testRouter, Name: "Guard"}) {
		t.Errorf("%+v", e)
	}
	saved, _ := c.SavedRouter(testRouter)
	if n := m[testRouter].notes(c, saved, theirs().Policies[1]); !slices.ContainsFunc(n, func(s string) bool { return strings.Contains(s, "Guard-2") }) {
		t.Errorf("notes %q", n)
	}
	device := func(s string) bool { return strings.Contains(s, "name of the device") }
	named, _ := copyConfig(c)
	named.Extensions[2].Code = "function connection(c) { return c.device === 'tv' }"
	if n, m := m[testRouter].notes(c, saved, theirs().Policies[1]), m[testRouter].notes(named, saved, theirs().Policies[1]); slices.ContainsFunc(n, device) || !slices.ContainsFunc(m, device) {
		t.Errorf("notes %q, %q", n, m)
	}

	// What an app changes in it, or takes away, comes back; new code comes.
	x, _ := copyConfig(c)
	x.Extensions[2].Code = mine
	got, _ := fitted(t, x, m)
	if got.Extensions[2].Code != code {
		t.Error("the router's code was changed here")
	}
	x.Extensions = x.Extensions[:2]
	if got, _ = fitted(t, x, m); len(got.Extensions) != 3 || got.Extensions[2].Name != "Guard-2" {
		t.Errorf("%+v", got.Extensions)
	}
	// One of the person's with its name and code, from another device, stays
	// theirs, and the router's has the name that the app gave it.
	x, _ = copyConfig(c)
	x.Extensions[2].Name = "Guard-3"
	x.Extensions = append(x.Extensions, config.Extension{Name: "Guard-2", Code: code})
	if got, _ = fitted(t, x, m); len(got.Extensions) != 4 || got.Extensions[2].Name != "Guard-3" || got.Extensions[2].From == nil || got.Extensions[3].From != nil {
		t.Errorf("%+v", got.Extensions)
	}
	if p := policyNamed(t, got, "Both"); p.Domains[0] != "extension:Guard-3" {
		t.Errorf("rules %q", p.Domains)
	}
	// Nor does it gather copies with an app that does not know the mark.
	x, _ = copyConfig(c)
	left := m
	for range 3 {
		for i := range x.Extensions {
			x.Extensions[i].From = nil
		}
		if x, left = fitted(t, x, left); len(x.Extensions) != 3 || x.Extensions[2].From == nil {
			t.Fatalf("%+v", x.Extensions)
		}
	}
	// A name that a rule of the person's has stays free, and one whose code the
	// router lost goes.
	x = followConfig()
	x.Policies[0].Domains = []string{"extension:guard"}
	if got, left = fitted(t, x, map[string]*followed{testRouter: {Policies: theirs()}}); len(got.Extensions) != 1 || got.Extensions[0].Name != "Guard-2" {
		t.Errorf("%+v", got.Extensions)
	}
	left = cloneFollowed(left)
	left[testRouter].Policies.Extensions = nil
	if got, _ = fitted(t, got, left); len(got.Extensions) != 0 {
		t.Errorf("%+v", got.Extensions)
	}
	// Two that the router lacks keep names of their own.
	x, two := followConfig(), theirs()
	x.Extensions = []config.Extension{{Name: "gone", Code: mine}}
	two.Policies[0].Domains = []string{"extension:gone", "extension:gone-2"}
	got, left = fitted(t, x, map[string]*followed{testRouter: {Policies: two}})
	p := policyNamed(t, got, "Anime")
	add := p
	add.Domains = append([]string{"b.example"}, p.Domains...)
	if e, err := left[testRouter].edit(got, p, add); err != nil || !slices.Equal(e.New.Domains, []string{"b.example", "extension:gone", "extension:gone-2"}) {
		t.Errorf("%q %q %v", p.Domains, e.New.Domains, err)
	}
	next := cloneFollowed(m)
	next[testRouter].Policies.Extensions = []follow.Extension{{Name: "Guard", Code: code + "\n"}}
	if got, _ = fitted(t, c, next); len(got.Extensions) != 3 || got.Extensions[2].Code != code+"\n" {
		t.Errorf("%+v", got.Extensions)
	}

	// Edited here, the router gets its own names.
	f := m[testRouter]
	want := anime
	want.Domains = append([]string{"extension:guard-2"}, anime.Domains...)
	e, err := f.edit(c, anime, want)
	if err != nil || !slices.Equal(e.New.Domains, []string{"extension:Guard", "anime.example", "extension[onfail=block]:Guard;is:tv # why", "extension:gone"}) {
		t.Errorf("%q %v", e.New.Domains, err)
	}
	want.Domains = []string{"extension:guard"}
	if _, err := f.edit(c, anime, want); err == nil {
		t.Error("an extension of the device's own went to the router")
	}

	// Made the person's own, with the code.
	own, _ := copyConfig(c)
	n := cloneFollowed(m)
	if err := makeOwn(own, n, both.ID, false); err != nil {
		t.Fatal(err)
	}
	own, _ = fitted(t, own, n)
	if p := policyNamed(t, own, "Both"); !slices.Equal(p.Domains, []string{"extension:Guard-3"}) || len(own.Extensions) != 4 {
		t.Errorf("%q %+v", p.Domains, own.Extensions)
	}

	// Not named any more, it goes, unless the person uses it.
	less := cloneFollowed(m)
	less[testRouter].Policies = routerPolicies()
	if got, left := fitted(t, c, less); len(got.Extensions) != 2 || left[testRouter].Extensions != nil {
		t.Errorf("%+v %v", got.Extensions, left[testRouter].Extensions)
	}
	uses, _ := copyConfig(c)
	uses.Policies[0].MITM = []string{"extension:site.example;run:guard-2"}
	if got, _ := fitted(t, uses, less); len(got.Extensions) != 3 || got.Extensions[2].From != nil {
		t.Errorf("%+v", got.Extensions)
	}
	// No longer followed: they go with the profile, or stay as the person's.
	bare, _ := copyConfig(c)
	bare.Profiles = nil
	if got, left := fit(bare, m, true, false); len(got.Extensions) != 2 || len(left) != 0 {
		t.Errorf("%+v", got.Extensions)
	}
	bare, _ = copyConfig(c)
	bare.Routers = nil
	if got, left := fit(bare, m, true, false); len(got.Extensions) != 3 || got.Extensions[2].From != nil || len(left) != 0 {
		t.Errorf("%+v", got.Extensions)
	}
}

// An extension of the rules used while new ones wait is in use.
func TestAgreedExtensionsUsed(t *testing.T) {
	for _, lines := range [][]string{{"extension:site.example;run:guard"}, {"@rules 2", `site.example -> run("guard")`},
		{"@rules 2.1", "@place mitm", `use bad from extension "guard"`, "site.example and bad() -> drop"}} {
		for _, p := range []config.Policy{{ID: 1, MITM: lines}, {ID: 1, MITMHeld: true, MITMAgreed: &config.MITMAgreed{Lines: lines}}} {
			cfg := config.Default()
			cfg.Policies = []config.Policy{p}
			if !extensionsUsed(cfg, nil)["guard"] {
				t.Errorf("not in use: %+v", p)
			}
		}
	}
}

// The same for a policy in version 2 of the rules.
func TestFollowedExtensionsInHiss(t *testing.T) {
	const code, mine = "function connection(c) { return 'work' }", "function connection(c) { return 'home' }"
	ps := routerPolicies()
	ps.Policies[0].Domains = []string{"@rules 2", "anime.example", `extension(on_fail: drop, "Guard") == "work" -> route`}
	ps.Policies[1].Domains = []string{"@rules 2", "fn is(n: text) = extension($n) == 'work'", "is('guard') and x.example", "extension('gone') == 'x' -> route"}
	ps.Extensions = []follow.Extension{{Name: "Guard", Code: code}}
	start := followConfig()
	start.Extensions = []config.Extension{{Name: "guard", Code: mine}, {Name: "Gone", Code: mine}}
	c, m := fitted(t, start, map[string]*followed{testRouter: {Policies: ps}})
	anime, both := policyNamed(t, c, "Anime"), policyNamed(t, c, "Both")
	if want := []string{"@rules 2", "anime.example", `extension(on_fail: drop, "Guard-2") == "work" -> route`}; !slices.Equal(anime.Domains, want) {
		t.Errorf("rules %q", anime.Domains)
	}
	if got := config.ExtensionsIn(both.Domains); !slices.Equal(got, []string{noExtension, "gone-2"}) {
		t.Errorf("asks %q: %q", got, both.Domains)
	}
	want := anime
	want.Domains = append(slices.Clone(anime.Domains), "b.example")
	if e, err := m[testRouter].edit(c, anime, want); err != nil || !slices.Equal(e.New.Domains, append(slices.Clone(ps.Policies[0].Domains), "b.example")) {
		t.Errorf("%q %v", e.New.Domains, err)
	}
	want.Domains = []string{"@rules 2", `extension("guard") == "work" -> route`}
	if _, err := m[testRouter].edit(c, anime, want); err == nil {
		t.Error("an extension of the device's own went to the router")
	}
	want = both
	want.Domains = append(slices.Clone(both.Domains), "b.example")
	if _, err := m[testRouter].edit(c, both, want); err == nil {
		t.Error("the router lost a name")
	}
	x, _ := copyConfig(c)
	if err := makeOwn(x, cloneFollowed(m), both.ID, false); err == nil {
		t.Error("made the person's own without its extension")
	}
	free, _ := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: ps}})
	if p := policyNamed(t, free, "Both"); !slices.Equal(p.Domains, ps.Policies[1].Domains) {
		t.Errorf("no name is taken: %q", p.Domains)
	}
	same := ps
	same.Policies = slices.Clone(ps.Policies)
	same.Policies[1].Domains = []string{"@rules 2", "fn is(n: text) = extension($n) == 'work'", "is('Guard') -> route", "is('Other') -> drop"}
	before, follows := fitted(t, start, map[string]*followed{testRouter: {Policies: ps}})
	follows[testRouter].Policies = same
	mixed, _ := fit(before, cloneFollowed(follows), false, false)
	if err := followable(mixed, before); err == nil || !strings.Contains(err.Error(), "rename that one") {
		t.Errorf("two names became one: %v", err)
	}
	before.Extensions[0].Name = "mine"
	renamed, _ := fit(before, follows, false, false)
	if err := followable(renamed, before); err != nil {
		t.Errorf("renamed: %v", err)
	}
	if p := policyNamed(t, renamed, "Both"); !slices.Equal(p.Domains, same.Policies[1].Domains) {
		t.Errorf("its name is free again: %q", p.Domains)
	}
	if err := makeOwn(c, m, anime.ID, false); err != nil {
		t.Fatal(err)
	}
	c, _ = fitted(t, c, m)
	if p := policyNamed(t, c, "Anime"); p.Domains[2] != `extension(on_fail: drop, "Guard-3") == "work" -> route` {
		t.Errorf("%q", p.Domains)
	}
}
