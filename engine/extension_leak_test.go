package engine

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/tag"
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

func killing(p config.Policy) config.Policy {
	on := true
	p.KillSwitch = &on
	return p
}

func (r *rig) forgetAsked() {
	r.w.mu.Lock()
	r.w.asked = nil
	r.w.mu.Unlock()
}

// At home the kill switch of the policy that asked holds against the router's
// way too, and a lookup tries its tunnel before the home's resolver.
func TestExtensionFailedAtHome(t *testing.T) {
	for _, kill := range []bool{false, true} {
		p := asking("tokyo")
		if kill {
			p = killing(p)
		}
		p.AtRouters = map[string]config.Place{"H": {Action: config.ActionTunnel}}
		r := newRigWith(t, []config.Policy{p,
			{ID: 2, Name: "tv", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"secret.example"},
				AtRouters: map[string]config.Place{"H": {Action: config.PlaceRouterPolicy, RouterPolicy: "tv"}}}},
			func(c *config.Config) {
				c.Mode = config.ModeConnected
				c.Routers = []config.Router{{Key: "H", Name: "Home"}}
			})
		r.e.SetHome("H", map[string]RouterRoute{RouteKey("tv", ""): {Name: "tv",
			Mark: func(netip.AddrPort) (tag.Mark, error) { return tag.Mark{}, nil }}})
		r.e.SetExtensions(fails)
		r.w.dns["secret.example"] = []string{"192.0.2.80"}
		r.lookup(t, "secret.example")
		if q := asked(r); slices.Contains(q, "direct secret.example") {
			t.Errorf("kill switch %v: %q", kill, q)
		}
		since := newest(r.e)
		r.get(t, "192.0.2.80:8443")
		want := "router:tv"
		if kill {
			want = "tokyo"
		}
		if via := last(t, r.e, since, "192.0.2.80:8443").Via; via != want {
			t.Errorf("kill switch %v: %s", kill, via)
		}
	}
}

// A call goes the way of the policy that asked, if that is more protected,
// also when it goes on later.
func TestExtensionFailedCallTaken(t *testing.T) {
	const peer = "203.0.114.6:50000"
	on := true
	asks := killing(asking("tokyo"))
	asks.ID = 2
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"video.example"}, Leak: config.Leak{WebRTC: &on}}, asks})
	var says error = errors.New("broken")
	r.e.SetExtensions(func(string, extension.Connection) (extension.Verdict, error) { return extension.Verdict{}, says })
	r.e.UDPIdle = 50 * time.Millisecond
	r.lookup(t, "video.example")
	r.e.names.keep(netip.MustParseAddr("203.0.113.10"), []string{"video.example"}, time.Hour, "")
	r.get(t, "203.0.113.10:443")
	say, again := r.call(t, peer)
	if via := say(stunRequest); via != "tokyo" {
		t.Errorf("the call: %q", via)
	}
	again()
	if via := say("sound"); via != "tokyo" {
		t.Errorf("it goes on: %q", via)
	}
	breaks(r, "tokyo")
	time.Sleep(4 * r.e.UDPIdle) // the flow of before ends
	again()
	if via := say("sound"); via != "" {
		t.Errorf("past the kill switch: %q", via)
	}
}

// Only one of the sites at an address is one the extension failed for.
func TestExtensionFailedSharedOne(t *testing.T) {
	r := newRig(t, []config.Policy{killing(asking("tokyo"))})
	r.e.SetExtensions(func(_ string, c extension.Connection) (extension.Verdict, error) {
		if slices.Contains(c.Names, "secret.example") {
			return extension.Verdict{}, errors.New("broken")
		}
		return extension.Verdict{}, nil
	})
	for _, n := range []string{"secret.example", "other.example"} {
		r.w.dns[n] = []string{"192.0.2.80"}
		r.lookup(t, n)
	}
	for name, want := range map[string]string{"secret.example": "tokyo", "other.example": "direct"} {
		if got, err := r.hello(t, "192.0.2.80:443", name); got != want+":192.0.2.80:443" {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	wantGet(t, r, "192.0.2.80:8443", "tokyo") // it does not say which
}

// Nor does the lookup of where a redirect: rule leads leave the tunnel.
func TestExtensionFailedRedirect(t *testing.T) {
	r := newRig(t, []config.Policy{asking("tokyo"),
		{ID: 2, Name: "moved", Enabled: true, Action: config.ActionDirect, Domains: []string{"redirect:old.example;to:new.example"}}})
	r.e.SetExtensions(fails)
	r.w.dns["new.example"] = []string{"192.0.2.80"}
	r.lookup(t, "old.example")
	if q := asked(r); len(q) == 0 || slices.Contains(q, "direct new.example") {
		t.Errorf("%q", q)
	}
}

// A name that an alias' tunnel does not know is not asked directly when an
// extension may have wanted it elsewhere.
func TestExtensionFailedAliasUnknown(t *testing.T) {
	for _, knows := range []string{"nyc", "tokyo"} {
		r := newRig(t, []config.Policy{asking("tokyo"),
			{ID: 2, Name: "cdn", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"**.cdn.example"}}})
		r.e.SetExtensions(fails)
		tcpLookup(t, r, "8.8.8.8:53", "video.example")
		r.forgetAsked()
		r.w.mu.Lock()
		r.w.dnsVia = map[string][]string{knows + " video.example": {"NXDOMAIN"}}
		r.w.mu.Unlock()
		if knows == "tokyo" {
			breaks(r, "nyc")
		}
		tcpLookup(t, r, "8.8.8.8:53", "video.example")
		if q := asked(r); slices.Contains(q, "direct video.example") {
			t.Errorf("%s: %q", knows, q)
		}
	}
}

// One of two tunnels that could be meant is still on its way.
func TestExtensionFailedHeld(t *testing.T) {
	too := asking("nyc")
	too.ID, too.Name = 2, "too"
	r := newRig(t, []config.Policy{asking("tokyo"), too})
	r.e.SetExtensions(fails)
	r.e.mu.Lock()
	delete(r.e.tunnels, "tokyo")
	r.e.mu.Unlock()
	r.e.SetWaiting(map[string]time.Time{"tokyo": time.Now().Add(time.Minute)})
	wantGet(t, r, "192.0.2.80:8443", "nyc")
	breaks(r, "nyc")
	if got, err := r.get(t, "192.0.2.80:8443"); err == nil {
		t.Errorf("not held: %q", got)
	}
}

// A lookup waits for the tunnel that could be meant, though there is one for
// the lookups that no policy takes.
func TestExtensionFailedLookupWaits(t *testing.T) {
	r := newRigWith(t, []config.Policy{asking("tokyo"),
		{ID: 2, Name: "direct", Enabled: true, Action: config.ActionDirect, Domains: []string{"work.example"}}},
		func(c *config.Config) { c.OtherDNS = "nyc" })
	r.e.SetExtensions(fails)
	r.w.dns["work.example"] = []string{"192.0.2.80"}
	r.e.mu.Lock()
	tokyo, nyc := r.e.tunnels["tokyo"], r.e.tunnels["nyc"]
	delete(r.e.tunnels, "tokyo")
	r.e.mu.Unlock()
	r.e.SetWaiting(map[string]time.Time{"tokyo": time.Now().Add(time.Minute)})
	r.e.HoldTimeout = 3 * time.Second
	time.AfterFunc(100*time.Millisecond, func() { r.e.Set(r.e.dec, map[string]Tunnel{"tokyo": tokyo, "nyc": nyc}) })
	r.lookup(t, "work.example")
	if q := asked(r); len(q) == 0 || slices.ContainsFunc(q, func(s string) bool { return s != "tokyo work.example" }) {
		t.Errorf("%q", q)
	}
}

// Devices on the own network are reached as they are.
func TestExtensionFailedNear(t *testing.T) {
	r := newRig(t, []config.Policy{killing(asking("tokyo"))})
	r.e.plat = nearWorld{r.w, netip.MustParsePrefix("192.168.7.0/24")}
	r.e.SetExtensions(fails)
	for dst, want := range map[string]int{"192.168.7.5": 0, "192.168.8.5": 1} {
		if v := r.e.plan(decide.Flow{Dst: netip.MustParseAddr(dst), Network: "tcp", Port: 443}).v; v.Policy != want {
			t.Errorf("%s: %+v", dst, v)
		}
	}
}

// Nor does another site's tunnel win at a shared address over the kill switch
// of the policy that asked.
func TestExtensionFailedSharedTunnel(t *testing.T) {
	for _, order := range [][]string{{"secret.example", "other.example"}, {"other.example", "secret.example"}} {
		p := killing(asking("tokyo"))
		p.Domains = []string{"!other.example", "extension:x"}
		r := newRig(t, []config.Policy{p,
			{ID: 2, Name: "other", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"other.example"}}})
		r.e.SetExtensions(fails)
		for _, n := range order {
			r.w.dns[n] = []string{"192.0.2.80"}
			r.lookup(t, n)
		}
		wantGet(t, r, "192.0.2.80:8443", "tokyo")
		breaks(r, "nyc")
		wantGet(t, r, "192.0.2.80:8443", "tokyo")
		if got, _ := r.hello(t, "192.0.2.80:443", "cloudflare-ech.com"); got != "tokyo:192.0.2.80:443" {
			t.Errorf("%q", got)
		}
	}
}

// The calls of a page follow it into the tunnel that it really took.
func TestExtensionFailedPageCall(t *testing.T) {
	on := true
	p := asking("tokyo")
	p.Leak = config.Leak{WebRTC: &on}
	r := newRig(t, []config.Policy{p})
	r.e.SetExtensions(func(_ string, c extension.Connection) (extension.Verdict, error) {
		if slices.Contains(c.Names, "video.example") {
			return extension.Verdict{}, errors.New("broken")
		}
		return extension.Verdict{}, nil
	})
	r.lookup(t, "video.example")
	wantGet(t, r, "203.0.113.10:443", "tokyo")
	if via := r.say(t, "203.0.114.5:50000", stunRequest); via != "tokyo" {
		t.Errorf("the call: %q", via)
	}
}

// What a no keeps in another site's tunnel at a shared address stays there.
func TestExtensionFailedSharedNo(t *testing.T) {
	r := newRig(t, []config.Policy{asking("tokyo"),
		{ID: 2, Name: "other", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"other.example"}}})
	r.e.SetExtensions(fails)
	for _, n := range []string{"other.example", "secret.example"} {
		r.w.dns[n] = []string{"192.0.2.80"}
		r.lookup(t, n)
	}
	breaks(r, "tokyo")
	wantGet(t, r, "192.0.2.80:8443", "nyc")
	if via := r.say(t, "192.0.2.80:9000", "hi"); via != "nyc" {
		t.Errorf("udp: %q", via)
	}
}
