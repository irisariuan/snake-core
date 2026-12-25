package engine

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// if:/then:/else: through the captured path: blocked while the site in
// if: is open, through the tunnel otherwise.
func TestConditionalRule(t *testing.T) {
	r := newRig(t, []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"tokyo"},
		Domains: []string{"if:video.example;", "then:drop:ads.example;", "else:route:ads.example"}}})
	ads := r.lookup(t, "ads.example")[0] + ":443"
	if got, err := r.get(t, ads); err != nil || got != "tokyo:"+ads {
		t.Fatalf("nothing open: %q %v", got, err)
	}
	// A datagram conversation stays open until it is closed.
	video := netip.MustParseAddr(r.lookup(t, "video.example")[0])
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(video, 443))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 100)
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(buf); err != nil || string(buf[:n]) != "tokyo:hi" {
		t.Fatalf("%q %v", buf[:n], err)
	}
	if got, err := r.get(t, ads); err == nil {
		t.Fatalf("video open, ads got through: %q", got)
	}
}

// A site a session still routes is looked up inside the tunnel, also
// after the condition stopped to hold; and nothing is decided in a pause.
func TestConditionalLookup(t *testing.T) {
	r := newRig(t, []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"tokyo"},
		Domains: []string{"if:video.example;then:route:ads.example", "drop[ttl=-1]:plain.example"}}})
	r.lookup(t, "ads.example")
	r.w.mu.Lock()
	for _, a := range r.w.asked {
		if a != "tokyo ads.example" {
			t.Errorf("asked %s", a)
		}
	}
	r.w.mu.Unlock()
	r.e.SetPause(Pause{On: true})
	plain := r.lookup(t, "plain.example")[0] + ":443"
	if got, err := r.get(t, plain); err != nil || got != "direct:"+plain {
		t.Errorf("paused: %q %v", got, err)
	}
	if l := r.e.Sessions().Permanent(); len(l) != 0 {
		t.Errorf("decided in a pause: %+v", l)
	}
}

// What only blocks does not send the name's lookups past the tunnel.
func TestBlockedLookupStaysInside(t *testing.T) {
	on := true
	for _, p := range []config.Policy{
		{Domains: []string{"**.example", "if:video.example;then:drop:ads.example;else:drop:ads.example"}},
		{Domains: []string{"ads.example", "drop[ttl=-1;set=toggle]:ads.example"}},
	} {
		p.ID, p.Name, p.Enabled, p.Tunnels, p.KillSwitch = 1, "p", true, []string{"tokyo"}, &on
		r := newRig(t, []config.Policy{p})
		ads := r.lookup(t, "ads.example")[0] + ":443"
		r.w.mu.Lock()
		for _, a := range r.w.asked {
			if a != "tokyo ads.example" {
				t.Errorf("%q: asked %s", p.Domains, a)
			}
		}
		r.w.mu.Unlock()
		if got, err := r.get(t, ads); err == nil {
			t.Errorf("%q: not blocked: %s", p.Domains, got)
		}
	}
}

// What one device looked up also counts for the device that share= names, in
// whatever case, and for no other.
func TestSharedWithNamedDevice(t *testing.T) {
	r := newRig(t, []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionBlock, Domains: []string{"drop[ttl=-1;set=toggle;share=Phone]:plain.example"}}})
	resp := r.e.resolve(config.App{Device: "tv"}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "plain.example", dnsmessage.TypeA))
	a, ok := parseAnswer(resp)
	if !ok || len(a.addrs) == 0 {
		t.Fatalf("no answer: %+v", a)
	}
	// Another device's answer does not say what an address is.
	if rt := r.e.plan(decide.Flow{App: config.App{Device: "phone"}, Dst: a.addrs[0], Network: "tcp", Port: 443}); rt.v.Matched {
		t.Errorf("without a name: %+v", rt.v)
	}
	for device, blocked := range map[string]bool{"tv": true, "phone": true, "tablet": false, "": false} {
		rt := r.e.plan(decide.Flow{App: config.App{Device: device}, Names: []string{"plain.example"}, Dst: a.addrs[0], Network: "tcp", Port: 443})
		if got := rt.v.Action == config.ActionBlock; got != blocked {
			t.Errorf("%q: %+v, want blocked %v", device, rt.v, blocked)
		}
	}
}
