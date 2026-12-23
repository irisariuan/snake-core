package engine

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/config"
	"golang.org/x/net/dns/dnsmessage"
)

// The lookup of a blocked site goes where the traffic goes that is not
// blocked: not directly past a tunnel that takes the rest.
func TestBlockedLookupWay(t *testing.T) {
	tunnel := func(id int, all bool, sites ...string) config.Policy {
		return config.Policy{ID: id, Name: "tunnel", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: config.Ptr(true), AllTraffic: all, Domains: sites}
	}
	block := func(sites ...string) config.Policy {
		return config.Policy{ID: 1, Name: "block", Enabled: true, Action: config.ActionBlock, Domains: sites}
	}
	direct := config.Policy{ID: 2, Name: "direct", Enabled: true, Action: config.ActionDirect, Domains: []string{"ads.example"}}
	blockApp := block()
	blockApp.Apps = []string{"name:curl"}
	curl := config.App{Path: "/usr/bin/curl"}
	for name, tc := range map[string]struct {
		pols  []config.Policy
		app   config.App
		other string
		want  string
	}{
		"drop in the tunnel's policy":         {[]config.Policy{tunnel(1, true, "drop:ads.example")}, config.App{}, "", "tokyo"},
		"pretend":                             {[]config.Policy{tunnel(1, true, "drop[type=pretend]:ads.example")}, config.App{}, "", "tokyo"},
		"drop inside a routed site":           {[]config.Policy{tunnel(1, false, "**.example", "drop:ads.example")}, config.App{}, "", "tokyo"},
		"drop outside the routed sites":       {[]config.Policy{tunnel(1, false, "video.example", "drop:ads.example")}, config.App{}, "", "direct"},
		"blocking policy, then the tunnel":    {[]config.Policy{block("ads.example"), tunnel(2, true)}, config.App{}, "", "tokyo"},
		"blocking policy with a drop":         {[]config.Policy{block("drop:ads.example"), tunnel(2, true)}, config.App{}, "", "tokyo"},
		"blocked app, then the tunnel":        {[]config.Policy{blockApp, tunnel(2, true)}, curl, "", "tokyo"},
		"excluded from the tunnel":            {[]config.Policy{block("ads.example"), tunnel(2, true, "!ads.example")}, config.App{}, "", "direct"},
		"only blocked":                        {[]config.Policy{block("ads.example")}, config.App{}, "", "direct"},
		"only blocked, other lookups":         {[]config.Policy{block("ads.example")}, config.App{}, "nyc", "nyc"},
		"blocked, then direct, other lookups": {[]config.Policy{block("ads.example"), direct}, config.App{}, "nyc", "nyc"},
		"blocked twice, then the tunnel":      {[]config.Policy{block("ads.example"), tunnel(2, true, "drop:ads.example")}, config.App{}, "", "tokyo"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRigWith(t, tc.pols, func(c *config.Config) { c.OtherDNS = tc.other })
			ask := func() []byte {
				r.w.mu.Lock()
				r.w.asked = nil
				r.w.mu.Unlock()
				return r.e.resolve(tc.app, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "ads.example", dnsmessage.TypeA))
			}
			if ask() == nil {
				t.Error("no answer")
			}
			if want := []string{tc.want + " ads.example"}; !slices.Equal(r.w.asked, want) {
				t.Errorf("asked %v, want %v", r.w.asked, want)
			}
			if tc.app.Path == "" {
				if got, err := r.get(t, "198.51.100.66:443"); err == nil {
					t.Errorf("not blocked: %s", got)
				}
			}
			if tc.want != "tokyo" {
				return
			}
			// The kill switch holds for it too.
			r.w.mu.Lock()
			r.w.down["tokyo"] = true
			r.w.mu.Unlock()
			if resp := ask(); resp != nil || len(r.w.asked) != 0 {
				t.Errorf("tunnel down: asked %v", r.w.asked)
			}
		})
	}
}

// Without the kill switch, a blocked name whose tunnel cannot look it up is
// asked through the tunnel chosen for other lookups before directly.
func TestBlockedLookupOtherTunnel(t *testing.T) {
	policy := func(set func(*config.Policy)) []config.Policy {
		p := config.Policy{ID: 1, Name: "tunnel", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: config.Ptr(false), AllTraffic: true, Domains: []string{"drop:ads.example"}}
		if set != nil {
			set(&p)
		}
		return []config.Policy{p}
	}
	gone := func(ids ...string) func(*rig) {
		return func(r *rig) {
			left := maps.Clone(r.e.tunnels)
			for _, id := range ids {
				delete(left, id)
			}
			r.e.Set(r.e.dec, left)
		}
	}
	down := func(ids ...string) func(*rig) {
		return func(r *rig) {
			for _, id := range ids {
				r.w.down[id] = true
			}
		}
	}
	for name, tc := range map[string]struct {
		pols  []config.Policy
		other string
		how   func(*rig)
		want  string
	}{
		"tunnel works":                 {policy(nil), "nyc", gone(), "tokyo ads.example"},
		"not connected":                {policy(nil), "nyc", gone("tokyo"), "nyc ads.example"},
		"does not answer":              {policy(nil), "nyc", down("tokyo"), "nyc ads.example"},
		"neither answers":              {policy(nil), "nyc", down("tokyo", "nyc"), "direct ads.example"},
		"neither connected":            {policy(nil), "nyc", gone("tokyo", "nyc"), "direct ads.example"},
		"none chosen":                  {policy(nil), "", down("tokyo"), "direct ads.example"},
		"kill switch":                  {policy(func(p *config.Policy) { p.KillSwitch = config.Ptr(true) }), "nyc", gone("tokyo"), ""},
		"other lookups in same tunnel": {policy(nil), "tokyo", down("tokyo"), "direct ads.example"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRigWith(t, tc.pols, func(c *config.Config) { c.OtherDNS = tc.other })
			tc.how(r)
			r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "ads.example", dnsmessage.TypeA))
			r.w.mu.Lock()
			defer r.w.mu.Unlock()
			if got := strings.Join(r.w.asked, ", "); got != tc.want {
				t.Errorf("asked %q, want %q", got, tc.want)
			}
		})
	}
	// It asks the chosen tunnel's resolver, not the policy's server.
	r := newRigWith(t, policy(func(p *config.Policy) { p.Leak.DNSServer = "9.9.9.9" }), func(c *config.Config) { c.OtherDNS = "nyc" })
	down("tokyo")(r)
	r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "ads.example", dnsmessage.TypeA))
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	if want := []string{"nyc 8.8.8.8"}; !slices.Equal(r.w.askedAt, want) {
		t.Errorf("asked at %v, want %v", r.w.askedAt, want)
	}
}
