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

// An app does not read the rules, so it has too much wait. What the person agreed to
// already does not, and the rest waits with what was in use before.
func TestAppHasMITMRulesWait(t *testing.T) {
	const text = "@rules 2.1\na.example" + mitmBlock
	settings := func(change func(c *config.Config, p *config.Policy)) *config.Config {
		c := config.Default()
		c.RuleLists = []config.RuleList{{Name: "L", Domains: inLines("@rules 2.1\nb.example\n@place mitm {\n  c.example\n}")}}
		c.Policies = []config.Policy{{ID: 1, UID: "u", Name: "p", Enabled: true, Action: config.ActionDirect, Domains: inLines(text)}}
		if change != nil {
			change(c, &c.Policies[0])
		}
		return c
	}
	other := strings.Replace(text, "bank", "other", 1)
	waiting := func(c *config.Config, p *config.Policy) {
		a, _ := c.Agree(*p)
		p.Domains, p.MITMHeld, p.MITMAgreed = inLines(other), true, &a
	}
	for _, x := range []struct {
		name     string
		was, now func(c *config.Config, p *config.Policy)
		waits    bool
		uses     string
	}{
		{"a comment", nil, func(_ *config.Config, p *config.Policy) { p.Domains = inLines(text + "\n# mine") }, false, "bank.example"},
		{"from version 2", func(_ *config.Config, p *config.Policy) {
			p.Domains, p.MITM = inLines("@rules 2\na.example"), inLines("@rules 2\nbank.example")
		}, nil, false, "bank.example"},
		{"another rule", nil, func(_ *config.Config, p *config.Policy) { p.Domains = inLines(other) }, true, "bank.example"},
		{"a list with some", nil, func(_ *config.Config, p *config.Policy) { p.Lists = []string{"L"} }, true, "bank.example"},
		{"the first ones", func(_ *config.Config, p *config.Policy) { p.Domains = inLines("@rules 2.1\na.example") }, nil, true, ""},
		{"still waits", waiting, func(_ *config.Config, p *config.Policy) { p.Domains = inLines(other + "\n# mine") }, true, "bank.example"},
		{"still waits, sent back", waiting, waiting, true, "bank.example"},
		{"back to what was", waiting, nil, false, "bank.example"},
		{"nothing meanwhile", nil, func(_ *config.Config, p *config.Policy) {
			p.Domains, p.MITMAgreed = inLines(other), &config.MITMAgreed{}
		}, true, ""},
		{"a new policy", func(_ *config.Config, p *config.Policy) { p.ID = 2 }, nil, true, ""},
	} {
		was, now := settings(x.was), settings(x.now)
		now.Policies[0].MITMHeld = true
		settleMITM(was, now)
		if err := now.Validate(); err != nil {
			t.Errorf("%s: %v", x.name, err)
			continue
		}
		if use, held := inUse(t, now, "p"); held != x.waits || x.uses == "" && use != "" || !strings.Contains(use, x.uses) || strings.Contains(use, "other") || strings.Contains(use, "c.example") {
			t.Errorf("%s: waits %v, in use %q", x.name, held, use)
		}
	}
	// Nothing waits that the app did not say waits.
	was, now := settings(nil), settings(func(_ *config.Config, p *config.Policy) { p.Domains = inLines(other) })
	if settleMITM(was, now); now.Policies[0].MITMHeld {
		t.Error("the person's own change waits")
	}
}
