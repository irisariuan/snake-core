package decide

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// A policy handed to a router that is not saved here: at every place its
// traffic is refused or takes its own tunnels, never the way of the router
// the device is at.
func TestMissingRouter(t *testing.T) {
	for _, mode := range []string{config.ModeIsolated, config.ModeConnected} {
		c := config.Default()
		c.Mode = mode
		c.Tunnels = []config.Tunnel{{ID: "wg", Name: "WG", Type: config.TypeWireGuard}}
		c.Routers = []config.Router{{Key: "home", Name: "Home"}}
		cabin := []config.Missing{{Kind: config.MissingRouter, ID: "cabin", Name: "Cabin"}}
		c.Policies = []config.Policy{
			{ID: 1, Name: "blocks", Enabled: true, Action: config.ActionVia, Via: "cabin", ViaFallback: config.FallbackBlock,
				CIDRs: []string{"192.0.2.0/24"}, Tunnels: []string{"wg"}, Missing: cabin},
			{ID: 2, Name: "falls back", Enabled: true, Action: config.ActionVia, Via: "cabin", Tunnels: []string{"wg"}, AllTraffic: true, Missing: cabin},
		}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		e := New(c, nil)
		for _, at := range []string{"", "home"} {
			for dst, tunnels := range map[string][]string{"192.0.2.1": nil, "198.51.100.1": {"wg"}} {
				v := e.Decide(Flow{Dst: netip.MustParseAddr(dst), At: at})
				if v.Action != config.ActionTunnel || !v.KillSwitch || !slices.Equal(v.Tunnels, tunnels) || v.Via != "Cabin" {
					t.Errorf("%s at %q to %s: %+v", mode, at, dst, v)
				}
			}
		}
	}
}
