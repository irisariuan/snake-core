package decide

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// Moving the list of HTTPS interception into the policies changes no way.
func TestMovedMITMChangesNoRoute(t *testing.T) {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "a", Name: "A", Type: config.TypeWireGuard, Enabled: true}}
	c.OtherDNS = "a"
	c.Routers = []config.Router{{Key: "cm91dGVyLWtleS1yb3V0ZXIta2V5LXJvdXRlci1rZXk=", Name: "Home"}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "kill", Enabled: true, Tunnels: []string{"a"}, KillSwitch: config.Ptr(true), Domains: []string{"kill.test"}, Leak: config.Leak{WebRTC: config.Ptr(true)}},
		{ID: 2, Name: "off", Tunnels: []string{"a"}, Domains: []string{"off.test"}},
		{ID: 3, Name: "app", Enabled: true, Tunnels: []string{"a"}, Apps: []string{"name:x"}},
		{ID: 4, Name: "block", Enabled: true, Action: config.ActionBlock, Domains: []string{"block.test"}},
	}
	c.Profiles = []config.Profile{{ID: 1, Name: "P", Policies: []int{1, 2}}}
	c.Global.KillSwitch, c.Global.Leak.WebRTC = config.Ptr(true), config.Ptr(true)
	c.MITM = config.MITM{On: true, Domains: []string{"*"}}
	for _, pick := range []int{0, 1} {
		c.ProfilePick = pick
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		m, moved, err := c.MoveMITM("Rest")
		if err != nil || moved.Added == "" {
			t.Fatal(err, moved)
		}
		was, now := New(c, nil), New(m, nil)
		for _, at := range []string{"", c.Routers[0].Key} {
			for _, n := range []string{"kill.test", "off.test", "block.test", "none.test", ""} {
				for _, app := range []string{"x", "y"} {
					for _, look := range []bool{false, true} {
						for _, as := range []int{0, 1} {
							f := Flow{App: config.App{Path: "/" + app}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: 443, At: at, As: as}
							if n != "" {
								f.Names = []string{n}
							}
							if look {
								f.Dst, f.Network, f.Port, f.Lookup = netip.Addr{}, "", 0, true
							}
							if a, b := was.Decide(f), now.Decide(f); !reflect.DeepEqual(a, b) {
								t.Fatalf("%+v: %+v, then %+v", f, a, b)
							}
						}
					}
				}
			}
			if was.OtherDNS(at) != now.OtherDNS(at) || was.Rest(at) != 0 || now.Rest(at) != 5 {
				t.Fatalf("at %q: rest %d", at, now.Rest(at))
			}
		}
	}
}
