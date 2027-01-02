package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// The policies of a router's settings take the devices they name.
func TestNetworkDevices(t *testing.T) {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "a", Type: config.TypeWireGuard, Name: "a"}, {ID: "b", Type: config.TypeWireGuard, Name: "b"}}
	c.Network = &config.Network{Groups: []config.DeviceGroup{{Name: "Kids", Devices: []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}}}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "kids", Enabled: true, Tunnels: []string{"a"}, Apps: []string{"group:Kids"}, ExcludeApps: []string{"device:02:00:00:00:00:02"},
			Domains: []string{"drop[onlookup=true]:a.example", "b.example"}},
		{ID: 2, Name: "vpn", Enabled: true, Tunnels: []string{"b"}, Apps: []string{"device:10.8.0.0/24"}},
	}
	if err := c.ValidateNetwork(); err != nil {
		t.Fatal(err)
	}
	e, d := New(c, nil), config.NewDevices(c.Network)
	app := func(addr, hw string) config.App { return d.App(netip.MustParseAddr(addr), hw) }
	child, left, other, vpn := app("192.168.1.2", "02:00:00:00:00:01"), app("192.168.1.3", "02:00:00:00:00:02"), app("192.168.1.4", "02:00:00:00:00:04"), app("10.8.0.7", "")
	dst := netip.MustParseAddr("203.0.113.1")
	for _, x := range []struct {
		who  string
		app  config.App
		want int
	}{{"child", child, 1}, {"left out", left, 0}, {"other", other, 0}, {"vpn", vpn, 2}} {
		if v := e.Decide(Flow{App: x.app, Names: []string{"b.example"}, Dst: dst}); v.Policy != x.want {
			t.Errorf("%s: policy %d, want %d", x.who, v.Policy, x.want)
		}
	}

	// What a lookup decides is only for a device of the group.
	s := NewSessions()
	a := netip.MustParseAddr("203.0.113.2")
	for _, x := range []config.App{child, left, other, {Path: "/bin/curl"}} {
		e.Looked(s, x, "", false, []string{"a.example"}, []netip.Addr{a}, false, false)
	}
	if l := s.List(); len(l) != 1 || l[0].Device != child.Device {
		t.Errorf("sessions: %+v", l)
	}
}
