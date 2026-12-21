//go:build windows

package platform

import (
	"net/netip"
	"testing"

	"github.com/tailscale/wf"
)

// Two interfaces' devices: the forward and inbound filters once, the
// lan ones per interface with keys of their own, every key one cleanup
// deletes.
func TestFilterRulesPerInterface(t *testing.T) {
	fw := &forwarding{CaptureLUID: 9, captureIndex: 3, Ins: []winIn{
		{Lan: "Ethernet", Nets: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, LUID: 1, index: 4, own: []netip.Addr{netip.MustParseAddr("192.168.1.10")}},
		{Lan: "OpenVPN", Nets: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}, LUID: 2, index: 5, own: []netip.Addr{netip.MustParseAddr("10.99.0.1")}},
	}}
	rules := filterRules(fw)
	if len(rules) != 3+3*2 {
		t.Fatalf("%d filters, want 9", len(rules))
	}
	all := map[wf.RuleID]bool{}
	for _, id := range allRules() {
		all[id] = true
	}
	seen := map[wf.RuleID]bool{}
	for _, r := range rules {
		if seen[r.ID] {
			t.Errorf("key %v twice", r.ID)
		}
		seen[r.ID] = true
		if !all[r.ID] {
			t.Errorf("filter %q: cleanup would not delete it", r.Name)
		}
	}
	if len(all) != 3+3*fwMaxIns {
		t.Errorf("%d keys for cleanup", len(all))
	}
	// The second interface's permit names its own index and network.
	devs := rules[5]
	if devs.ID != ruleFor(fwRuleDevs, 1) || devs.Action != wf.ActionPermit {
		t.Fatalf("rule 5 is %q", devs.Name)
	}
	var idx, net bool
	for _, c := range devs.Conditions {
		if c.Field == wf.FieldSourceInterfaceIndex && c.Value == uint32(5) {
			idx = true
		}
		if c.Field == wf.FieldIPSourceAddress && c.Value == netip.MustParsePrefix("10.99.0.0/24") {
			net = true
		}
		if c.Field == wf.FieldIPSourceAddress && c.Value == netip.MustParsePrefix("192.168.1.0/24") {
			t.Error("the second interface's devices may pose as the first's")
		}
	}
	if !idx || !net {
		t.Errorf("permit conditions %v", devs.Conditions)
	}
}
