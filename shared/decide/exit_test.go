package decide

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// A policy goes by the exit it has in the profile that runs, and its rules
// stay one policy's.
func TestExitOfProfile(t *testing.T) {
	c := &config.Config{UseExits: true, Mode: config.ModeConnected,
		Tunnels: []config.Tunnel{{ID: "a", Name: "A", Type: config.TypeWireGuard}, {ID: "b", Name: "B", Type: config.TypeWireGuard}},
		Routers: []config.Router{{Key: "R", Name: "Flat", Tunnel: "b"}},
		Exits: []config.Exit{{ID: "x", Name: "X", Tunnels: []string{"a"}, KillSwitch: true, Leak: config.Leak{BlockQUIC: config.Ptr(true)}},
			{ID: "y", Name: "Y", Kind: config.ExitRouter, Router: "R", RouterPolicy: "P", Fallback: config.FallbackBlock}},
		Policies: []config.Policy{{ID: 1, Name: "Films", Enabled: true, Exit: "x", Domains: []string{"films.example"}},
			{ID: 2, Name: "Rest", Enabled: true, Exit: config.ExitBlock, AllTraffic: true}},
		Profiles: []config.Profile{{ID: 1, Name: "Away", Policies: []int{1}},
			{ID: 2, Name: "Home", Routers: []string{"R"}, Policies: []int{1, 2}, Exits: map[int]string{1: "y", 2: config.ExitDirect}},
			{ID: 3, Name: "Trip", Policies: []int{1, 2}, Exits: map[int]string{1: "y"}}},
		DefaultProfile: 1}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	ask := func(at, name, network string, killOnly bool) Verdict {
		return New(c, nil).Decide(Flow{At: at, Names: []string{name}, Dst: netip.MustParseAddr("93.184.216.34"), Network: network, Port: 443, KillOnly: killOnly})
	}
	if v := ask("", "films.example", "tcp", false); v.Action != config.ActionTunnel || !slices.Equal(v.Tunnels, []string{"a"}) || !v.KillSwitch || v.Policy != 1 {
		t.Errorf("away: %+v", v)
	}
	if v := ask("", "films.example", "udp", false); v.Rule != "leak:quic" {
		t.Errorf("away, QUIC: %+v", v)
	}
	if v := ask("", "other.example", "tcp", false); v.Matched {
		t.Errorf("away, a policy that is off there: %+v", v)
	}
	for _, network := range []string{"tcp", "udp"} {
		if v := ask("R", "films.example", network, false); v.Action != config.ActionRouter || v.RouterPolicy != "P" {
			t.Errorf("at the router, %s: %+v", network, v)
		}
	}
	if v := ask("R", "other.example", "tcp", false); v.Action != config.ActionDirect || v.Policy != 2 {
		t.Errorf("at the router: %+v", v)
	}
	c.ProfilePick = 3
	if v := ask("", "films.example", "tcp", false); !slices.Equal(v.Tunnels, []string{"b"}) || v.Via != "Flat" || !v.KillSwitch {
		t.Errorf("picked: %+v", v)
	}
	if v := ask("", "other.example", "tcp", false); v.Action != config.ActionBlock {
		t.Errorf("picked, the rest: %+v", v)
	}
	if v := ask("", "other.example", "tcp", true); v.Matched {
		t.Errorf("paused: %+v", v)
	}
}
