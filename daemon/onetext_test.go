package daemon

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/follow"
)

const mitmBlock = "\n@place mitm {\n  bank.example\n}"

func inLines(s string) []string { return strings.Split(s, "\n") }

// inUse are the MITM rules that a policy opens sites by, and whether others wait.
func inUse(t *testing.T, c *config.Config, name string) (string, bool) {
	p := policyNamed(t, c, name)
	return strings.Join(c.Intercepts()[p.ID].Hiss, "\n"), p.MITMHeld
}

// The MITM rules in the text of a router's policy are carried out there. They come into
// use here, where the policy becomes the person's own, only with their yes.
func TestRouterMITMRulesWait(t *testing.T) {
	for _, tab := range []string{"", "@rules 2.1\n@place mitm\nown.example", "@rules 2\nown.example"} {
		r := routerPolicies()
		r.Policies[0].Domains, r.Policies[0].Lists = inLines("@rules 2.1\nanime.example"+mitmBlock), nil
		c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: r}})
		if tab != "" {
			i := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.Name == "Anime" })
			c.Policies[i].MITM = inLines(tab)
			c, m = fitted(t, c, m)
		}
		if use, held := inUse(t, c, "Anime"); use != tab || held {
			t.Errorf("%q: followed: %q %v", tab, use, held)
		}
		own, _ := copyConfig(c)
		states := cloneFollowed(m)
		if err := makeOwn(own, states, policyNamed(t, own, "Anime").ID, false); err != nil {
			t.Fatal(err)
		}
		own, _ = fit(own, states, false, false)
		gone, _ := copyConfig(c)
		gone.Routers = nil
		left, _ := fit(gone, m, true, true)
		again, _ := copyConfig(c)
		stopped, _ := fit(again, map[string]*followed{}, false, true)
		for what, now := range map[string]*config.Config{"made own": own, "router gone": left, "not followed any more": stopped} {
			if err := now.Validate(); err != nil {
				t.Errorf("%q: %s: %v", tab, what, err)
			}
			if use, held := inUse(t, now, "Anime"); use != tab || !held {
				t.Errorf("%q: %s: in use %q, waits %v", tab, what, use, held)
			}
			if p := policyNamed(t, now, "Anime"); len(p.MITM) > 0 || tab != "" && !strings.Contains(strings.Join(p.Domains, "\n"), "own.example") {
				t.Errorf("%q: %s: not one text: %q %q", tab, what, p.Domains, p.MITM)
			}
		}
	}
}

// Nor do those that the router puts in a list which an own policy uses.
func TestRouterListMITMRulesWait(t *testing.T) {
	with := func(list string) follow.Policies {
		r := routerPolicies()
		r.Lists[0].Domains, r.Policies[0].Domains = inLines("@rules 2.1\nfilms.example"+list), inLines("@rules 2.1\nanime.example")
		return r
	}
	for _, own := range []string{"", "\n@place mitm {\n  my.example\n}"} {
		c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: with("")}})
		i := slices.IndexFunc(c.RuleLists, func(l config.RuleList) bool { return l.From != nil })
		c.Policies = append(slices.Clone(c.Policies), config.Policy{ID: 90, Name: "My", Enabled: true, Action: config.ActionDirect, Lists: []string{c.RuleLists[i].Name}, Domains: inLines("@rules 2.1\nmy.example" + own)})
		c, m = fitted(t, c, m)
		before, held := inUse(t, c, "My")
		if held {
			t.Error("waits by itself")
		}
		m[testRouter].Policies = with(mitmBlock)
		out, _ := fitted(t, c, m)
		if use, held := inUse(t, out, "My"); use != before || !held {
			t.Errorf("%q: in use %q, waits %v", own, use, held)
		}
	}
}

// An app says yes with mitm_held: the policy has no mitm that it could send.
func TestYesInOneText(t *testing.T) {
	was := config.Default()
	was.Policies = []config.Policy{{ID: 1, UID: "u", Name: "p", Action: config.ActionDirect, Domains: inLines("@rules 2.1\na.example" + mitmBlock), MITMHeld: true}}
	if err := was.Validate(); err != nil {
		t.Fatal(err)
	}
	// So does one in version 2 that has them from a list.
	two := config.Default()
	two.RuleLists = []config.RuleList{{Name: "l", Domains: inLines("@rules 2.1\n@place mitm\nbank.example")}}
	two.Policies = []config.Policy{{ID: 1, UID: "u", Name: "p", Action: config.ActionDirect, Domains: inLines("@rules 2\na.example"), Lists: []string{"l"}, MITMHeld: true}}
	now, _ := copyConfig(two)
	now.Policies[0].MITMHeld = false
	if keepMITM([]byte(`{"policies":[{"mitm_held":false}]}`), two, now, false); now.Policies[0].MITMHeld {
		t.Error("from a list: waits")
	}
	for sent, held := range map[string]bool{"": true, `"mitm_held":false,`: false} {
		now, _ := copyConfig(was)
		now.Policies[0].MITMHeld = false
		text, _ := json.Marshal(now.Policies[0].Domains)
		keepMITM([]byte(`{"policies":[{`+sent+`"id":1,"domains":`+string(text)+`}]}`), was, now, false)
		if now.Policies[0].MITMHeld != held {
			t.Errorf("%q: waits %v", sent, !held)
		}
	}
}

// An app that has the MITM rules of a list wait only says so: the policy's own go on, and
// where nothing is new nothing waits.
func TestListWaitsForYes(t *testing.T) {
	block := func(site string) string { return strings.ReplaceAll(mitmBlock, "bank", site) }
	was := config.Default()
	was.RuleLists = []config.RuleList{{Name: "l", Domains: inLines("@rules 2.1\nads.example" + block("list"))}}
	was.Policies = []config.Policy{{ID: 1, UID: "u", Name: "p", Action: config.ActionDirect, Domains: inLines("@rules 2.1\na.example" + block("own"))}}
	save := func(was *config.Config, more string, change func(c *config.Config)) *config.Config {
		now, _ := copyConfig(was)
		change(now)
		now.Policies[0].MITMHeld = true
		holdMITM([]byte(`{"policies":[{"mitm_held":true`+more+`}]}`), was, now)
		if err := now.Validate(); err != nil {
			t.Fatal(err)
		}
		return now
	}
	chosen := save(was, "", func(c *config.Config) { c.Policies[0].Lists = []string{"l"} })
	if a := chosen.Policies[0].MITMAgreed; len(a.Texts) != 1 {
		t.Errorf("it goes on with %q", a.Texts)
	}
	if use, held := inUse(t, chosen, "p"); !held || !strings.Contains(use, "own.") || strings.Contains(use, "list.") {
		t.Errorf("list chosen: in use %q, waits %v", use, held)
	}
	back := save(chosen, "", func(c *config.Config) { c.Policies[0].Lists = nil })
	if use, held := inUse(t, back, "p"); held || !strings.Contains(use, "own.") {
		t.Errorf("list taken out again: in use %q, waits %v", use, held)
	}
	still := save(chosen, "", func(c *config.Config) { c.Policies[0].Name = "q" })
	if use, held := inUse(t, still, "q"); !held || !strings.Contains(use, "own.") {
		t.Errorf("still waits: in use %q, waits %v", use, held)
	}
	none := save(was, `,"mitm_agreed":null`, func(c *config.Config) { c.Policies[0].Lists = []string{"l"} })
	if use, held := inUse(t, none, "p"); !held || use != "" {
		t.Errorf("told to use nothing: in use %q, waits %v", use, held)
	}
	// With a yes, and then other rules in the list.
	yes, _ := copyConfig(chosen)
	yes.Policies[0].MITMHeld = false
	if err := yes.Validate(); err != nil {
		t.Fatal(err)
	}
	same := save(yes, "", func(c *config.Config) {
		c.RuleLists[0].Domains = inLines("@rules 2.1\nads.example\nmore.example" + block("list"))
	})
	if use, held := inUse(t, same, "p"); held || !strings.Contains(use, "list.") {
		t.Errorf("only policy rules changed: in use %q, waits %v", use, held)
	}
	other := save(yes, "", func(c *config.Config) { c.RuleLists[0].Domains = inLines("@rules 2.1\nads.example" + block("new")) })
	if use, held := inUse(t, other, "p"); !held || !strings.Contains(use, "list.") || strings.Contains(use, "new.") {
		t.Errorf("list changed: in use %q, waits %v", use, held)
	}
	// Nor do they go on for connections that the policy did not take before.
	app := save(was, "", func(c *config.Config) { c.Policies[0].Apps = []string{"name:curl"} })
	app.Policies[0].MITMHeld = false
	nothing := save(app, "", func(c *config.Config) {
		c.Policies[0].Apps, c.Policies[0].Domains = nil, inLines("@rules 2.1"+block("own"))
	})
	if use, held := inUse(t, nothing, "p"); !held || use != "" {
		t.Errorf("takes nothing now: in use %q, waits %v", use, held)
	}
	// The same where it waited already, also for an app that sends back what goes on.
	for _, sends := range []bool{false, true} {
		then := save
		if sends {
			then = func(was *config.Config, _ string, change func(c *config.Config)) *config.Config {
				agreed, _ := json.Marshal(was.Policies[0].MITMAgreed)
				return save(was, `,"mitm_agreed":`+string(agreed), change)
			}
		}
		waits := save(app, "", func(c *config.Config) { c.Policies[0].Lists = []string{"l"} })
		if use, held := inUse(t, waits, "p"); !held || !strings.Contains(use, "own.") {
			t.Fatalf("for curl: in use %q, waits %v", use, held)
		}
		nothing := then(waits, "", func(c *config.Config) {
			c.Policies[0].Apps, c.Policies[0].Lists, c.Policies[0].Domains = nil, nil, inLines("@rules 2.1"+block("own"))
		})
		if use, held := inUse(t, nothing, "p"); !held || use != "" {
			t.Errorf("%v: takes nothing later: in use %q, waits %v", sends, use, held)
		}
		wide, _ := copyConfig(app)
		wide.Policies[0].Domains = inLines("@rules 2.1\na.example" + block("**"))
		wide.Policies[0].Content = []config.ContentRule{{Direction: "download", Where: "body", Pattern: "x"}}
		wide = save(wide, "", func(c *config.Config) {
			c.Policies[0].Domains = append(c.Policies[0].Domains, inLines(block("new"))...)
		})
		if _, held := inUse(t, wide, "p"); !held || wide.Policies[0].MITMAgreed == nil {
			t.Fatal("does not go on for curl")
		}
		all := then(wide, "", func(c *config.Config) { c.Policies[0].AllTraffic = true })
		if use, held := inUse(t, all, "p"); !held || use != "" || all.Policies[0].MITMAgreed != nil {
			t.Errorf("%v: for all traffic: in use %q, waits %v", sends, use, held)
		}
		gone := then(wide, "", func(c *config.Config) {
			c.Policies[0].AllTraffic, c.Policies[0].Domains = true, inLines("@rules 2.1\na.example")
		})
		if use, held := inUse(t, gone, "p"); !held || use != "" || gone.Policies[0].MITMAgreed != nil {
			t.Errorf("%v: for all traffic, without MITM rules: in use %q, waits %v", sends, use, held)
		}
	}
	// Content rules are for all that the policy takes, so they wait when that is more.
	content, _ := copyConfig(app)
	content.Policies[0].Content = []config.ContentRule{{Direction: "download", Where: "body", Pattern: "x"}}
	more := save(content, "", func(c *config.Config) { c.Policies[0].Apps = nil })
	if use, held := inUse(t, more, "p"); !held || !strings.Contains(use, "own.") || len(more.Intercepts()[1].Content) > 0 {
		t.Errorf("content rules for more: in use %q, waits %v", use, held)
	}
	// A new redirect would show another site under the old name.
	led := save(yes, "", func(c *config.Config) {
		c.Policies[0].Domains = append(c.Policies[0].Domains, "old.example -> redirect(new.example)")
	})
	if _, held := inUse(t, led, "p"); !held {
		t.Error("a new redirect does not wait")
	}
}

// Settings that say that a policy is from a router, which is not so.
func TestForgedOrigin(t *testing.T) {
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionDirect, Domains: inLines("@rules 2.1\na.example" + mitmBlock), From: &config.Origin{Router: "x", ID: 3}}}
	out, _ := fit(c, map[string]*followed{}, true, true)
	if use, held := inUse(t, out, "p"); use != "" || !held {
		t.Errorf("in use %q, waits %v", use, held)
	}
}

// A router's list that brings a redirect and MITM rules at once: what the person had
// agreed to goes on once the redirect is gone.
func TestListWithRedirectAndMITM(t *testing.T) {
	with := func(more string) follow.Policies {
		r := routerPolicies()
		r.Lists[0].Domains, r.Policies[0].Domains = inLines("@rules 2.1\nfilms.example"+more), inLines("@rules 2.1\nanime.example")
		return r
	}
	c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: with("")}})
	name := c.RuleLists[slices.IndexFunc(c.RuleLists, func(l config.RuleList) bool { return l.From != nil })].Name
	c.Policies = append(slices.Clone(c.Policies), config.Policy{ID: 90, Name: "My", Enabled: true, Action: config.ActionDirect, Lists: []string{name}, Domains: inLines("@rules 2.1\na.example" + strings.ReplaceAll(mitmBlock, "bank", "my"))})
	c, m = fitted(t, c, m)
	mine, _ := inUse(t, c, "My")
	m[testRouter].Policies = with("\nred.example -> redirect(evil.example)" + mitmBlock)
	c, m = fitted(t, c, m)
	m[testRouter].Policies = with(mitmBlock)
	c, _ = fitted(t, c, m)
	if use, held := inUse(t, c, "My"); use != mine || !strings.Contains(use, "my.") || !held {
		t.Errorf("in use %q, not %q; waits %v", use, mine, held)
	}
}
