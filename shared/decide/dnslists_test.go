package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// The person's own lists say which servers are refused, and which names are
// answered "no such name".
func TestOwnDNSLists(t *testing.T) {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, AllTraffic: true, Leak: config.Leak{BlockDoH: config.Ptr(true), OwnDoH: true}}}
	c.DNSLists = config.DNSLists{DoHAddresses: []string{"203.0.113.53"}, DoHDomains: []string{"doh.example"}, CanaryDomains: []string{"canary.example"}}
	to := func(dst string, names ...string) Flow {
		return Flow{Network: "tcp", Port: 443, Dst: netip.MustParseAddr(dst), Names: names}
	}
	ask := func(name string) Flow { return Flow{Names: []string{name}, Lookup: true} }
	for _, always := range []bool{false, true} {
		if always {
			c.BlockDoH, c.Policies = config.BlockAlways, nil
		}
		e := New(c, nil)
		for _, x := range []struct {
			f    Flow
			want bool
		}{
			{to("203.0.113.53"), true}, {to("8.8.8.8"), false},
			{to("198.51.100.1", "a.doh.example"), true}, {to("198.51.100.1", "dns.google"), false},
		} {
			if v := e.Decide(x.f); (v.Action == config.ActionBlock) != x.want {
				t.Errorf("always %v, %v %v: %+v", always, x.f.Dst, x.f.Names, v)
			}
		}
		for name, want := range map[string]bool{"canary.example": true, "use-application-dns.net": false, "doh.example": always, "dns.google": false} {
			if _, ok := e.NoSuchName(ask(name)); ok != want {
				t.Errorf("always %v: %s answered %v", always, name, ok)
			}
		}
	}

	// A name in both lists: refused as a server's while the other answer is off.
	c.DoHCanary, c.DNSLists.CanaryDomains = config.Ptr(false), []string{"doh.example", "canary.example"}
	e := New(c, nil)
	if v, ok := e.NoSuchName(ask("doh.example")); !ok || v.Rule != "dns:doh" {
		t.Errorf("a name in both lists: %+v %v", v, ok)
	}
	if _, ok := e.NoSuchName(ask("canary.example")); ok {
		t.Error("answered while that is off")
	}
}
