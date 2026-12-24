package engine

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
)

// firsts are policies whose extension fails, before the ones a test is about.
func firsts() map[string]config.Policy {
	direct, block := asking("nyc"), asking("nyc")
	direct.Action, direct.Tunnels = config.ActionDirect, nil
	block.Action, block.Tunnels = config.ActionBlock, nil
	return map[string]config.Policy{"direct": direct, "block": block, "tunnel": asking("nyc")}
}

// A later policy still finds what it takes by the name of an address.
func TestExtensionFailedReverseDNS(t *testing.T) {
	for name, first := range firsts() {
		t.Run(name, func(t *testing.T) {
			p := sitePolicy(siteRule)
			p.ID = 2
			r := reverseRig(t, []config.Policy{first, p}, nil)
			r.e.SetExtensions(fails)
			wantGet(t, r, "203.0.113.30:443", "tokyo")
		})
	}
}

// A tunnel of a policy whose extension failed is tried before the network
// itself, and with a kill switch nothing else is.
func TestExtensionFailedKillSwitch(t *testing.T) {
	on := true
	p := asking("tokyo")
	p.KillSwitch = &on
	r := newRig(t, []config.Policy{p})
	r.e.SetExtensions(fails)
	r.w.dns["work.example"] = []string{"192.0.2.80"}
	r.lookup(t, "work.example")
	wantGet(t, r, "192.0.2.80:8443", "tokyo")
	if via := r.say(t, "192.0.2.80:9000", "hi"); via != "tokyo" {
		t.Errorf("udp: %q", via)
	}
	breaks(r, "tokyo")
	if got, err := r.get(t, "192.0.2.80:8443"); err == nil {
		t.Errorf("%q", got)
	}
	if via := r.say(t, "192.0.2.80:9001", "hi"); via != "" {
		t.Errorf("udp: %q", via)
	}
}

// Two sites at one address: the one with the kill switch keeps its tunnel.
func TestExtensionFailedSharedAddress(t *testing.T) {
	for name, first := range firsts() {
		t.Run(name, func(t *testing.T) {
			on := true
			r := newRigWith(t, []config.Policy{first,
				{ID: 2, Name: "kill", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: &on, Domains: []string{"secret.example"}}},
				func(c *config.Config) { c.SniffSNI = true })
			r.e.SetExtensions(fails)
			r.w.dns["secret.example"] = []string{"192.0.2.80"}
			r.w.dns["plain2.example"] = []string{"192.0.2.80"}
			r.lookup(t, "secret.example")
			r.lookup(t, "plain2.example")
			if got, err := r.hello(t, "192.0.2.80:443", "secret.example"); got != "tokyo:192.0.2.80:443" {
				t.Errorf("%q %v", got, err)
			}
			breaks(r, "tokyo")
			if got, _ := r.hello(t, "192.0.2.80:443", "secret.example"); got != "" {
				t.Errorf("past the kill switch: %q", got)
			}
		})
	}
}

// A call stays in the policy of the page that began it.
func TestExtensionFailedCallStays(t *testing.T) {
	for name, first := range firsts() {
		t.Run(name, func(t *testing.T) {
			const peer = "203.0.114.5:50000"
			on := true
			r := newRig(t, []config.Policy{first,
				{ID: 2, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: &on, Domains: []string{"video.example"}, Leak: config.Leak{WebRTC: &on}}})
			r.e.SetExtensions(fails)
			r.lookup(t, "video.example")
			wantGet(t, r, "203.0.113.10:443", "tokyo")
			if via := r.say(t, peer, stunRequest); via != "tokyo" {
				t.Errorf("the call: %q", via)
			}
			breaks(r, "tokyo")
			if via := r.say(t, peer, stunRequest); via != "" {
				t.Errorf("past the kill switch: %q", via)
			}
		})
	}
}

// A lookup that the router's policy could have taken is not sent out directly
// in its place where a no keeps it in a tunnel.
func TestExtensionFailedRouterLookup(t *testing.T) {
	on := true
	home := asking("nyc")
	home.AtRouters = map[string]config.Place{"H": {Action: config.PlaceRouterPolicy, RouterPolicy: "tv"}}
	r := newRigWith(t, []config.Policy{home,
		{ID: 2, Name: "kill", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: &on, Domains: []string{"secret.example"},
			AtRouters: map[string]config.Place{"H": {Action: config.ActionTunnel}}}},
		func(c *config.Config) {
			c.Mode = config.ModeConnected
			c.Routers = []config.Router{{Key: "H", Name: "Home"}}
		})
	r.e.SetHome("H", nil)
	r.e.SetExtensions(fails)
	r.w.dns["secret.example"] = []string{"192.0.2.80"}
	r.lookup(t, "secret.example")
	for _, q := range asked(r) {
		if q != "tokyo secret.example" {
			t.Errorf("the lookup went out as %q", q)
		}
	}
	f := decide.Flow{Names: []string{"secret.example"}, Dst: netip.MustParseAddr("192.0.2.80"), Network: "tcp", Port: 443}
	if v := r.e.plan(f).v; v.Policy != 2 || v.Action != config.ActionTunnel {
		t.Errorf("%+v", v)
	}
}
