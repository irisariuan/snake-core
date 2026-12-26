package daemon

import (
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// A direct path away from home is for the exit the policy has there, not for
// that of another profile.
func TestAwayUses(t *testing.T) {
	to := func(id, router, rp, tunnel string) config.Exit {
		return config.Exit{ID: id, Name: id, Kind: config.ExitRouter, Router: router, RouterPolicy: rp, Tunnels: []string{tunnel}, KillSwitch: true}
	}
	c := &config.Config{Version: 1, UseExits: true,
		Tunnels:  []config.Tunnel{{ID: "a", Name: "A", Type: config.TypeWireGuard}, {ID: "b", Name: "B", Type: config.TypeWireGuard}},
		Routers:  []config.Router{{Key: "R1", Name: "One", Tunnel: "a"}, {Key: "R2", Name: "Two", Tunnel: "b"}},
		Exits:    []config.Exit{to("jp", "R1", "JP", "a"), to("us", "R2", "US", "b")},
		Policies: []config.Policy{{ID: 1, Name: "P", Enabled: true, Exit: "jp"}},
		Profiles: []config.Profile{{ID: 1, Name: "Two", Routers: []string{"R2"}, Policies: []int{1}, Exits: map[int]string{1: "us"}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for pick, want := range map[int]awayUse{0: {"R1", "JP", "", 1}, 1: {"R2", "US", "", 1}} {
		c.ProfilePick = pick
		if got := awayUses(c); len(got) != 1 || got[0] != want {
			t.Errorf("profile %d: %+v, want %+v", pick, got, want)
		}
	}
}
