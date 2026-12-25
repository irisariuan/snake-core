package config

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func routerSettings() *Config {
	c := Default()
	c.Tunnels = []Tunnel{{ID: "wgx1", Type: TypeWireGuard, Name: "Tokyo"}, {ID: "wgx2", Type: TypeWireGuard, Name: "Tokyo"}}
	c.Network = &Network{
		Devices:  []NetworkDevice{{Name: "TV", ID: "02:00:00:00:00:01"}, {Name: "Office", ID: "10.8.0.0/24"}},
		Groups:   []DeviceGroup{{Name: "Kids", Devices: []string{"02:00:00:00:00:01", "10.8.0.2"}}},
		Tunnels:  []string{"wgc1"},
		Platform: json.RawMessage(`{"queue_base":7000}`),
	}
	c.Policies = []Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"wgc1", "wgx2"}, Selection: SelectSpeed,
		Apps: []string{"group:Kids", "device:02:00:00:00:00:09"}, ExcludeApps: []string{"device:10.8.0.0/24"}, Platform: json.RawMessage(`{"stop_idle":true}`)}}
	return c
}

func TestNetwork(t *testing.T) {
	c := routerSettings()
	if err := c.ValidateNetwork(); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var back Config
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.ValidateNetwork(); err != nil {
		t.Fatal(err)
	}
	// What only the router knows, and a tunnel of its system, stay.
	if got, _ := json.Marshal(&back); string(got) != string(b) || len(back.Policies[0].Tunnels) != 2 {
		t.Errorf("read back:\n%s\n%s", got, b)
	}

	for want, change := range map[string]func(*Config){
		"no such group":      func(c *Config) { c.Policies[0].Apps[0] = "group:kids" },
		"app rule \"group:x": func(c *Config) { c.Policies[0].ExcludeApps[0] = "group:x" },
		"app rule \"group:y": func(c *Config) { c.Policies[0].Domains = []string{"app:(group:y):example.com"} },
		"app rule \"group:z": func(c *Config) {
			c.RuleLists = []RuleList{{Name: "l", Domains: []string{"app:(group:z):example.com"}}}
		},
		"app rule \"group:v": func(c *Config) { c.Policies[0].MITM = []string{`drop[app="group:v"]:example.com`} },
		"app rule \"group:w": func(c *Config) { c.MITM.SiteRules = []string{`drop[app="group:w"]:example.com`} },
		"only device:":       func(c *Config) { c.Policies[0].Apps[0] = "name:curl" },
		"\"tv\" is no hard":  func(c *Config) { c.Policies[0].Apps[0] = "device:TV" },
		"\"02:00:00\" is no": func(c *Config) { c.Policies[0].ExcludeApps[0] = "device:02:00:00" },
		"/120\" is no":       func(c *Config) { c.Network.Groups[0].Devices[0] = "::ffff:10.8.0.0/120" },
		"interception": func(c *Config) {
			c.Policies[0].Content = []ContentRule{{Direction: ContentDownload, Where: ContentBody, Pattern: "x", Apps: []string{"group:u"}}}
		},
		"one device's":        func(c *Config) { c.Policies[0].Apps[0] = "device:~02" },
		"unknown tunnel":      func(c *Config) { c.Policies[0].Tunnels[0] = "wgc2" },
		"exists twice":        func(c *Config) { c.Network.Groups = append(c.Network.Groups, c.Network.Groups[0]) },
		"no hardware address": func(c *Config) { c.Network.Devices[0].ID = "TV" },
		"\"wgx1\" is not":     func(c *Config) { c.Network.Tunnels[0] = "wgx1" },
		"selection":           func(c *Config) { c.Policies[0].Selection = "any" },
		"no network":          func(c *Config) { c.Network = nil },
	} {
		c := routerSettings()
		change(c)
		for range 2 { // what is refused stays refused
			if err := c.ValidateNetwork(); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v", want, err)
			}
		}
	}
}

// A phone or computer never uses a router's settings: rules for devices of
// its network would match nothing, and the traffic would go out directly.
func TestNetworkElsewhere(t *testing.T) {
	c := routerSettings()
	if err := c.Validate(); !errors.Is(err, ErrNetwork) {
		t.Errorf("a router's settings: %v", err)
	}
	b, _ := json.Marshal(c)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrNetwork) {
		t.Errorf("from a file: %v", err)
	}
	c.Network = nil
	if err := c.Validate(); !errors.Is(err, ErrNetwork) {
		t.Errorf("one policy of a router: %v", err)
	}
	// What was no error before is none now: such a rule
	// matches nothing, unless a program had that very name.
	c = Default()
	c.Tunnels = []Tunnel{{ID: "t", Type: TypeWireGuard}}
	c.Policies = []Policy{{ID: 1, Name: "p", Tunnels: []string{"t"}, Apps: []string{"group:Kids", "group:", "children:group:Kids"},
		ExcludeApps: []string{"children:group:x"}, Domains: []string{"app:(children:group:x):example.com"}, Platform: json.RawMessage("null")}}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func TestGroupRule(t *testing.T) {
	r, err := ParseApp("group: Kids ")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Match(App{Device: "tv", Groups: []string{"TVs", "Kids"}}) || r.Match(App{Device: "Kids", Path: "/bin/group:Kids"}) {
		t.Error("a group rule is for the devices of the group")
	}
	for _, old := range []string{"group:", "children:group:Kids"} {
		if r, err := ParseApp(old); err != nil || r.Kind != AppName {
			t.Errorf("%q is no longer the name of a program: %v", old, err)
		}
	}
}

func TestDeviceOfNetwork(t *testing.T) {
	d := NewDevices(&Network{Groups: []DeviceGroup{
		{Name: "Kids", Devices: []string{"02-00-00-00-00-0A", "10.8.0.2"}},
		{Name: "VPN", Devices: []string{"10.8.0.0/24", "fd00:8::/64"}},
		{Name: "None"},
	}})
	const hw = "02:00:00:00:00:0a"
	for _, c := range []struct {
		addr, hw string
		rules    string // those that match
		not      string
	}{
		{"192.168.1.5", "02:00:00:00:00:0A", "device:" + hw + " device:02-00-00-00-00-0A device:192.168.1.5 device:192.168.1.0/24 group:Kids", "group:VPN group:None device:192.168.1.50 device:fe80::/10"},
		{"fe80::5%br0", hw, "device:" + hw + " device:fe80::/10 group:Kids", "device:192.168.1.5"},
		{"::ffff:10.8.0.2", "", "device:10.8.0.2 device:::ffff:10.8.0.2 device:10.8.0.0/24 group:Kids group:VPN", "device:" + hw + " group:None device:10.8.0.20"},
		{"fd00:8::9", "", "device:fd00:8:0::9 group:VPN", "group:Kids"},
		{"192.168.1.6", "", "device:192.168.1.6", "device:" + hw + " group:Kids group:VPN device:10.8.0.0/24"},
	} {
		a := d.App(netip.MustParseAddr(c.addr), c.hw)
		for _, r := range strings.Fields(c.rules) {
			if p, err := ParseApp(r); err != nil || !p.Match(a) {
				t.Errorf("%s is not for %+v (%v)", r, a, err)
			}
		}
		for _, r := range strings.Fields(c.not) {
			if p, err := ParseApp(r); err != nil || p.Match(a) {
				t.Errorf("%s is for %+v (%v)", r, a, err)
			}
		}
	}
	// One device, whichever way it comes; and nobody is no device.
	if a, b := d.App(netip.MustParseAddr("192.168.1.5"), hw), d.App(netip.MustParseAddr("fd00::5"), hw); a.Device != b.Device {
		t.Errorf("%q and %q", a.Device, b.Device)
	}
	if a := NewDevices(nil).App(netip.Addr{}, ""); a.Known() {
		t.Errorf("%+v", a)
	}
	if a := d.App(netip.MustParseAddr("10.8.0.9"), "00:00:00:00:00:00"); a.Device != "10.8.0.9" {
		t.Errorf("no hardware address: %+v", a)
	}
	// A computer's server knows its devices by name only.
	if r, _ := ParseApp("device:10.8.0.0/24"); r.Match(App{Device: "phone"}) || !r.Match(App{Device: "10.8.0.0/24"}) {
		t.Error("a device's name")
	}
}
