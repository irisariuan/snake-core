package engine

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/rdns"
)

// Addresses with reverse DNS names: .30 is really host.site.example, .31
// only says so, .32 is ok.site.example, .33 has none.
func reverseRig(t *testing.T, pols []config.Policy, set func(*config.Config)) *rig {
	t.Helper()
	r := newRigWith(t, pols, set)
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	r.w.dns["30.113.0.203.in-addr.arpa"] = []string{"host.site.example"}
	r.w.dns["31.113.0.203.in-addr.arpa"] = []string{"host.site.example"}
	r.w.dns["32.113.0.203.in-addr.arpa"] = []string{"ok.site.example"}
	r.w.dns["host.site.example"] = []string{"203.0.113.30"}
	r.w.dns["ok.site.example"] = []string{"203.0.113.32"}
	return r
}

func (r *rig) questions() []string {
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	return slices.Clone(r.w.asked)
}

func sitePolicy(rules ...string) config.Policy {
	return config.Policy{ID: 1, Name: "site", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: config.Ptr(true), Domains: rules}
}

const siteRule = "route[matchReverseDNS=true]:**.site.example"

func wantGet(t *testing.T, r *rig, dst, via string) {
	t.Helper()
	if got, err := r.get(t, dst); err != nil || got != via+":"+dst {
		t.Errorf("%s went %q (%v), want %s", dst, got, err, via)
	}
}

func TestReverseDNS(t *testing.T) {
	r := reverseRig(t, []config.Policy{sitePolicy(siteRule, "!ok.site.example")}, nil)
	since := newest(r.e)
	wantGet(t, r, "203.0.113.30:443", "tokyo")
	rec := last(t, r.e, since, "203.0.113.30:443")
	if rec.Name != "" || rec.ReverseName != "host.site.example" || !strings.Contains(rec.Verdict.Rule, "site.example") {
		t.Errorf("record: %+v", rec)
	}
	n := len(r.questions())
	since = newest(r.e)
	wantGet(t, r, "203.0.113.30:80", "tokyo")
	if rec := last(t, r.e, since, "203.0.113.30:80"); rec.ReverseName != "host.site.example" {
		t.Errorf("second record: %+v", rec)
	}
	if q := r.questions(); len(q) != n {
		t.Errorf("asked again: %v", q)
	}
	since = newest(r.e)
	wantGet(t, r, "203.0.113.31:443", "direct") // the name does not lead back
	if rec := last(t, r.e, since, "203.0.113.31:443"); rec.ReverseName != "" {
		t.Errorf("a false name is shown: %+v", rec)
	}
	wantGet(t, r, "203.0.113.32:443", "direct") // excluded
	wantGet(t, r, "203.0.113.33:443", "direct") // no name
	for _, q := range r.questions() {
		if !strings.HasPrefix(q, "tokyo ") {
			t.Errorf("asked outside the tunnel: %s", q)
		}
	}
}

func TestReverseDNSUDP(t *testing.T) {
	r := reverseRig(t, []config.Policy{sitePolicy(siteRule)}, nil)
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("203.0.113.30:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("hi"))
	buf := make([]byte, 64)
	if n, err := c.Read(buf); err != nil || string(buf[:n]) != "tokyo:hi" {
		t.Errorf("%q %v", buf[:n], err)
	}
}

// Nobody is asked when the answer could change nothing, or when there is no
// tunnel to ask through.
func TestReverseDNSNotAsked(t *testing.T) {
	with := func(change func(*config.Policy)) config.Policy {
		p := sitePolicy(siteRule)
		change(&p)
		return p
	}
	for name, c := range map[string]struct {
		pols []config.Policy
		dst  string
		via  string
		set  func(*rig)
	}{
		"no option":       {[]config.Policy{sitePolicy("route:**.site.example")}, "203.0.113.30:443", "direct", nil},
		"policy off":      {[]config.Policy{with(func(p *config.Policy) { p.Enabled = false })}, "203.0.113.30:443", "direct", nil},
		"private address": {[]config.Policy{sitePolicy(siteRule)}, "10.9.8.7:443", "direct", nil},
		"shared address":  {[]config.Policy{sitePolicy(siteRule)}, "100.64.8.7:443", "direct", nil},
		"address rule first": {[]config.Policy{
			{ID: 2, Name: "nets", Enabled: true, Tunnels: []string{"nyc"}, CIDRs: []string{"203.0.113.0/24"}},
			sitePolicy(siteRule)}, "203.0.113.30:443", "nyc", nil},
		"same policy's address rule": {[]config.Policy{with(func(p *config.Policy) { p.CIDRs = []string{"203.0.113.0/24"} })}, "203.0.113.30:443", "tokyo", nil},
		"block policy":               {[]config.Policy{with(func(p *config.Policy) { p.Action, p.Tunnels, p.KillSwitch = config.ActionBlock, nil, nil })}, "203.0.113.30:443", "direct", nil},
		"tunnel not there": {[]config.Policy{sitePolicy(siteRule)}, "203.0.113.30:443", "direct", func(r *rig) {
			r.e.mu.Lock()
			delete(r.e.tunnels, "tokyo")
			r.e.mu.Unlock()
		}},
		"looked up": {[]config.Policy{sitePolicy(siteRule)}, "198.51.100.20:443", "direct", func(r *rig) {
			r.w.mu.Lock()
			r.w.dns["20.100.51.198.in-addr.arpa"] = []string{"host.site.example"}
			r.w.mu.Unlock()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := reverseRig(t, c.pols, nil)
			if c.set != nil {
				c.set(r)
			}
			if name == "looked up" {
				r.lookup(t, "plain.example")
			}
			wantGet(t, r, c.dst, c.via)
			for _, q := range r.questions() {
				if strings.Contains(q, "arpa") {
					t.Errorf("asked %s", q)
				}
			}
		})
	}
}

// With the tunnel down the question is lost, never sent directly.
func TestReverseDNSTunnelDown(t *testing.T) {
	r := reverseRig(t, []config.Policy{sitePolicy(siteRule)}, nil)
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	start := time.Now()
	wantGet(t, r, "203.0.113.30:443", "direct")
	if d := time.Since(start); d > rdns.Wait+2*time.Second {
		t.Errorf("held for %s", d)
	}
	for _, q := range r.questions() {
		if strings.Contains(q, "arpa") {
			t.Errorf("asked %s", q)
		}
	}
}

func TestReverseDNSPaused(t *testing.T) {
	r := reverseRig(t, []config.Policy{sitePolicy(siteRule)}, nil)
	r.e.SetPause(Pause{On: true})
	wantGet(t, r, "203.0.113.30:443", "direct")
	if q := r.questions(); len(q) > 0 {
		t.Errorf("asked %v", q)
	}
	r.e.SetPause(Pause{On: true, KeepKill: true})
	wantGet(t, r, "203.0.113.30:443", "tokyo") // its kill switch goes on
}

// A name that blockdns=1 refuses is not looked up here either.
func TestReverseDNSBlockedName(t *testing.T) {
	r := reverseRig(t, []config.Policy{sitePolicy(siteRule, "drop[blockdns=1]:host.site.example")}, nil)
	wantGet(t, r, "203.0.113.30:443", "direct")
	for _, q := range r.questions() {
		if strings.HasSuffix(q, "host.site.example") {
			t.Errorf("asked %s", q)
		}
	}
}

// Many connections to one address at once make one lookup.
func TestReverseDNSOnce(t *testing.T) {
	r := reverseRig(t, []config.Policy{sitePolicy(siteRule)}, nil)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() { wantGet(t, r, "203.0.113.30:443", "tokyo") })
	}
	wg.Wait()
	if q := r.questions(); len(q) != 2 {
		t.Errorf("asked %v", q)
	}
}

// setSite swaps the rules, with the tunnels as they are.
func (r *rig) setSite(t *testing.T, pols ...config.Policy) {
	t.Helper()
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "tokyo", Type: config.TypeWireGuard, Enabled: true}, {ID: "nyc", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = pols
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r.e.Set(decide.New(c, nil), r.e.tunnels)
}

func TestReverseDNSRulesChange(t *testing.T) {
	r := reverseRig(t, []config.Policy{sitePolicy(siteRule)}, nil)
	wantGet(t, r, "203.0.113.30:443", "tokyo")
	r.setSite(t, sitePolicy(siteRule, "!host.site.example"))
	wantGet(t, r, "203.0.113.30:443", "direct")

	r = reverseRig(t, []config.Policy{sitePolicy(siteRule, "drop[blockdns=1]:host.site.example")}, nil)
	wantGet(t, r, "203.0.113.30:443", "direct")
	r.setSite(t, sitePolicy(siteRule))
	wantGet(t, r, "203.0.113.30:443", "tokyo")
}

// An encrypted DNS server that does not answer does not bring the question
// out in the open through another policy's tunnel.
func TestReverseDNSEncrypted(t *testing.T) {
	private := sitePolicy(siteRule)
	private.Leak = config.Leak{DNSServer: "192.0.2.53", DNSProtocol: config.DNSOverTLS, DNSTLSName: "dns.example"}
	other := sitePolicy(siteRule)
	other.ID, other.Name, other.Tunnels, other.Leak = 2, "other", []string{"nyc"}, config.Leak{DNSServer: "192.0.2.54"}
	r := reverseRig(t, nil, nil)
	s := newSecureServer(t, r.w)
	r.e.secure.roots, r.e.secure.quiet = s.roots, 100*time.Millisecond
	r.e.tunnels["tokyo"] = &secureTunnel{&fakeTunnel{w: r.w, id: "tokyo"}, s}
	r.setSite(t, private, other)
	wantGet(t, r, "203.0.113.30:443", "tokyo")
	if s.conns.Load() == 0 {
		t.Error("the encrypted server was not asked")
	}

	r = reverseRig(t, nil, nil)
	r.w.down["tokyo"] = true
	r.setSite(t, private, other)
	wantGet(t, r, "203.0.113.30:443", "direct")
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	if len(r.w.askedAt) > 0 {
		t.Errorf("asked in the open: %q", r.w.askedAt)
	}
}

// A call that goes on stays where it is when its address's name is found.
func TestReverseDNSCallGoesOn(t *testing.T) {
	on := true
	site := sitePolicy(siteRule)
	site.ID, site.Tunnels, site.Leak.DNSServer = 2, []string{"nyc"}, "192.0.2.54"
	r := reverseRig(t, []config.Policy{
		{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}, Leak: config.Leak{WebRTC: &on}},
		site,
	}, nil)
	peer := netip.MustParseAddrPort("203.0.113.30:50000")
	src := netip.MustParseAddrPort("10.77.0.2:40000")
	r.e.calls.keepFlow(quicFlow{sniffKey(config.App{}), src, peer}, callFlow{policy: 1})
	f := decide.Flow{Dst: peer.Addr(), Network: "udp", Port: peer.Port()}
	got, _, over := r.e.callAs(f, src, nil)
	over()
	if got.As != 1 || len(r.questions()) > 0 {
		t.Errorf("%+v, asked %q", got, r.questions())
	}
	if f := r.e.withReverse(f); len(f.Reverse) == 0 {
		t.Error("no name found")
	}
	if got, _, over = r.e.callAs(f, src, nil); got.As != 1 || got.Reverse != nil {
		t.Errorf("once the name is known: %+v", got)
	}
	over()
}

// With names read from connections to port 443: one that says none.
func TestReverseDNSSniffed(t *testing.T) {
	r := reverseRig(t, []config.Policy{sitePolicy(siteRule)}, func(c *config.Config) { c.SniffSNI = true })
	wantGet(t, r, "203.0.113.30:443", "tokyo")

	// Without IPv6 here, one whose name may put it into a tunnel is not
	// refused unseen.
	a := netip.MustParseAddrPort("[2001:4860::30]:443")
	r.e.reverse.Names(t.Context(), a.Addr(), func(string) bool { return false }, func(context.Context) (rdns.Found, error) {
		return rdns.Found{Names: []string{"host.site.example"}}, nil
	})
	r.e.tunnels["tokyo"].(*fakeTunnel).v6 = true
	r.e.sniffed.failed(config.App{}, netip.MustParseAddr("2001:4860::99"), Record{Via: "direct"}, syscall.ENETUNREACH)
	answered := false
	r.e.sniffTCP(config.App{}, nil, a, func() (net.Conn, error) { answered = true; return nil, net.ErrClosed }, func() {})
	if !answered {
		t.Error("refused")
	}
	// Its lookup found nothing, there is nobody to ask, or no rule has the
	// option: refused, so that the program takes IPv4.
	refuses := func(what string) {
		t.Helper()
		r.e.sniffed.failed(config.App{}, netip.MustParseAddr("2001:4860::99"), Record{Via: "direct"}, syscall.ENETUNREACH)
		answered = false
		r.e.sniffTCP(config.App{}, nil, a, func() (net.Conn, error) { answered = true; return nil, net.ErrClosed }, func() {})
		if answered {
			t.Error("answered:", what)
		}
	}
	a = netip.MustParseAddrPort("[2001:4860::31]:443")
	refuses("no name")
	r.setSite(t, sitePolicy("route:**.site.example"))
	refuses("no option")
	r.setSite(t, sitePolicy(siteRule))
	// Another map: what Set left running may still read the old one.
	left := maps.Clone(r.e.tunnels)
	delete(left, "tokyo")
	r.e.mu.Lock()
	r.e.tunnels = left
	r.e.mu.Unlock()
	refuses("no tunnel")
}

// The record of a call that goes on and is blocked shows its address's name.
func TestReverseDNSBlockedCall(t *testing.T) {
	const peer = "203.0.113.30:50000"
	on := true
	video := config.Policy{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}, Leak: config.Leak{WebRTC: &on}}
	site := sitePolicy(siteRule)
	site.ID, site.Tunnels, site.Leak.DNSServer = 2, []string{"nyc"}, "192.0.2.54"
	r := reverseRig(t, []config.Policy{video}, nil)
	r.e.UDPIdle = 200 * time.Millisecond
	r.lookup(t, "video.example")
	r.get(t, "203.0.113.10:443")
	say, again := r.call(t, peer)
	if via := say(stunRequest); via != "tokyo" {
		t.Fatalf("the call: %q", via)
	}
	again()
	r.setSite(t, video, site)
	wantGet(t, r, "203.0.113.30:443", "nyc") // finds the name
	site.Domains = append(site.Domains, "drop:cidr:203.0.113.30/32")
	r.setSite(t, video, site)
	since := newest(r.e)
	if via := say("\x80\x6fsound of a call"); via != "" {
		t.Fatalf("went %s", via)
	}
	if rec := last(t, r.e, since, peer); rec.Via != "block" || rec.ReverseName != "host.site.example" {
		t.Errorf("record: %+v", rec)
	}
}
