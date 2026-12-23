package engine

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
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
	wantGet(t, r, "203.0.113.30:80", "tokyo")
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
