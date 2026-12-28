package engine

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// A site that a redirect: rule leads elsewhere, on the list of its policy.
func TestInterceptedRedirect(t *testing.T) {
	r, m := mitmRig(t)
	set := func(rules ...string) {
		t.Helper()
		c := config.Default()
		c.Policies = []config.Policy{{ID: 1, Name: "Moved", Enabled: true, KillSwitch: config.Ptr(true), Tunnels: []string{"tokyo"}, Domains: rules, MITM: []string{"*"}}}
		r.e.Set(decide.New(c, nil), r.e.tunnels)
		if err := m.Configure(config.MITM{On: true}, c.Intercepts()); err != nil {
			t.Fatal(err)
		}
	}
	r.w.dns["old.example"] = []string{"198.51.100.1"}
	set("redirect:old.example;to:video.example")
	r.lookup(t, "old.example")
	since := newest(r.e)
	if ours, via := r.browse(t, secure, "old.example"); !ours || via != "tokyo" {
		t.Fatalf("intercepted %v, by %q: %+v", ours, via, m.Status())
	}
	if rec := last(t, r.e, since, secure); !rec.Intercepted || rec.Name != "old.example" || rec.Verdict.Redirect != "video.example" {
		t.Errorf("record %+v", rec)
	}
	// All that was asked about the new name went the policy's way.
	if a := asked(r); !slices.Contains(a, "tokyo video.example") || slices.Contains(a, "direct video.example") || slices.Contains(a, "tokyo old.example") {
		t.Errorf("asked %v", a)
	}
	// Another site that is taken to be at the address is not shown as this one.
	if ours, _ := r.browse(t, secure, "bank.example"); ours {
		t.Error("another site was taken for the one the rule leads to")
	}
	// What it is an alias of is asked about the same way.
	_, ask := r.e.ledSite(decide.Flow{Dst: netip.MustParseAddr("203.0.113.10")}, decide.Verdict{Policy: 1, Redirect: "video.example"}, "old.example")
	if ask == nil || ask(context.Background(), "udp", query(t, "alias.example", dnsmessage.TypeHTTPS)) == nil || !slices.Contains(asked(r), "tokyo alias.example") {
		t.Errorf("the alias: %v", asked(r))
	}
	// Without a line for it: only by itself.
	for _, auto := range []bool{false, true} {
		c := config.Default()
		c.Policies = []config.Policy{{ID: 1, Name: "Moved", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"redirect:old.example;to:video.example", "bank.example"}, MITMAuto: auto}}
		r.e.Set(decide.New(c, nil), r.e.tunnels)
		if err := m.Configure(config.MITM{On: true}, c.Intercepts()); err != nil {
			t.Fatal(err)
		}
		r.lookup(t, "old.example")
		if ours, _ := r.browse(t, secure, "old.example"); ours != auto {
			t.Errorf("by itself %v: intercepted %v", auto, ours)
		}
	}
	// A rule for another app opens nothing for this one.
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "Moved", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"app:(name:nobody):redirect:*;to:video.example", "old.example"}, MITMAuto: true}}
	r.e.Set(decide.New(c, nil), r.e.tunnels)
	if err := m.Configure(config.MITM{On: true}, c.Intercepts()); err != nil {
		t.Fatal(err)
	}
	r.lookup(t, "old.example")
	if ours, via := r.browse(t, secure, "old.example"); ours || via != "tokyo" {
		t.Errorf("another app's rule: intercepted %v, by %q", ours, via)
	}
	// Nor does one for an address, also where another rule leads names around it.
	c = config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "Moved", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"redirect:=plain.example;to:203.0.113.10", "redirect:~plain;to:video.example"}, MITMAuto: true}}
	r.e.Set(decide.New(c, nil), r.e.tunnels)
	if err := m.Configure(config.MITM{On: true}, c.Intercepts()); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"plain.example": false, "myplain.example": true} {
		r.lookup(t, name)
		if ours, via := r.browse(t, secure, name); ours != want || via != "tokyo" {
			t.Errorf("%s: intercepted %v, by %q", name, ours, via)
		}
	}
	// While new rules wait, those agreed to go on, but for a site that a new
	// one leads elsewhere, to a name or to an address.
	for _, to := range []string{"video.example", "203.0.113.10"} {
		for _, agreed := range []bool{false, true} {
			c := config.Default()
			rule := "redirect:=plain.example;to:" + to
			p := config.Policy{ID: 1, Name: "Moved", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{rule, "video.example"}, MITM: []string{"new.example"}, MITMHeld: true, MITMAgreed: &config.MITMAgreed{Lines: []string{"*"}}}
			if agreed {
				p.MITMAgreed.Redirects = []string{rule}
			}
			c.Policies = []config.Policy{p}
			r.e.Set(decide.New(c, nil), r.e.tunnels)
			if err := m.Configure(config.MITM{On: true}, c.Intercepts()); err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]bool{"plain.example": agreed, "video.example": true} {
				r.lookup(t, name)
				if ours, _ := r.browse(t, secure, name); ours != want {
					t.Errorf("to %s, agreed %v: %s intercepted %v", to, agreed, name, ours)
				}
			}
		}
	}
	// By the address.
	set("redirect:198.51.100.1;to:203.0.113.10")
	if to, _ := r.e.ledSite(decide.Flow{Dst: netip.MustParseAddr("198.51.100.1")}, decide.Verdict{Policy: 1, Redirect: "203.0.113.10"}, "old.example"); to != "203.0.113.10" {
		t.Errorf("by address: %q", to)
	}
}
