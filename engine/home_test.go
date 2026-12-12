package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/tag"
)

// markWorld shows the mark a direct connection was opened with.
type markWorld struct{ *world }

func (w markWorld) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	via := "direct"
	if m, ok := tag.From(ctx); ok {
		if m.DSCP != 0 {
			via = fmt.Sprintf("dscp%d", m.DSCP)
		}
		if m.Register != nil {
			if err := m.Register(ctx, network, 40000, dst); err != nil {
				return nil, err
			}
			via = "registered"
		}
	}
	return w.serve(via, network, dst), nil
}

// At home in connected mode the router carries the traffic: connections
// of policies that name a policy of the router are marked for it, the
// device's own tunnels are not used, and the kill switch covers a policy
// the router stopped offering.
func TestHomeRoutes(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "tagged", Enabled: true, Tunnels: []string{"tokyo"}, RouterPolicy: "Tokyo apps", CIDRs: []string{"203.0.113.0/24"}, KillSwitch: config.Ptr(true)},
		{ID: 2, Name: "registered", Enabled: true, Tunnels: []string{"nyc"}, RouterPolicy: "Work", CIDRs: []string{"198.51.100.0/24"}, KillSwitch: config.Ptr(true)},
		{ID: 3, Name: "gone, strict", Enabled: true, Tunnels: []string{"tokyo"}, RouterPolicy: "Removed", CIDRs: []string{"192.0.2.0/25"}, KillSwitch: config.Ptr(true)},
		{ID: 4, Name: "gone, loose", Enabled: true, Tunnels: []string{"tokyo"}, RouterPolicy: "Removed", CIDRs: []string{"192.0.2.128/25"}},
		{ID: 5, Name: "device only", Enabled: true, Tunnels: []string{"nyc"}, CIDRs: []string{"100.64.0.0/24"}, KillSwitch: config.Ptr(true)},
		{ID: 6, Name: "blocked", Enabled: true, Action: config.ActionBlock, CIDRs: []string{"100.64.1.0/24"}},
	})
	r.e.plat = markWorld{r.w}
	want := func(dst, say string) {
		t.Helper()
		got, err := r.get(t, dst)
		if say == "" {
			if err == nil {
				t.Errorf("%s: connected (%q), want a refusal", dst, got)
			}
			return
		}
		if err != nil || got != say+":"+dst {
			t.Errorf("%s: %q %v, want %q", dst, got, err, say+":"+dst)
		}
	}
	// Away: the device's own tunnels.
	want("203.0.113.1:443", "tokyo")
	want("198.51.100.1:443", "nyc")
	want("192.0.2.1:443", "tokyo")
	want("100.64.0.1:443", "nyc")
	want("8.8.8.8:443", "direct")

	var registered []string
	r.e.SetHome(true, map[int]RouterRoute{
		1: {Name: "Tokyo apps", Mark: func(netip.AddrPort) (tag.Mark, error) { return tag.Mark{DSCP: 27}, nil }},
		2: {Name: "Work", Mark: func(dst netip.AddrPort) (tag.Mark, error) {
			if dst.Addr() == netip.MustParseAddr("198.51.100.99") {
				return tag.Mark{}, errors.New("cannot be registered")
			}
			return tag.Mark{Register: func(_ context.Context, proto string, port int, to netip.AddrPort) error {
				registered = append(registered, fmt.Sprintf("%s %d %s", proto, port, to))
				return nil
			}}, nil
		}},
		3: {Name: "Removed"},
		4: {Name: "Removed"},
	})
	want("203.0.113.1:443", "dscp27")
	if rec := last(t, r.e); rec.Via != "router:Tokyo apps" || rec.Error != "" {
		t.Errorf("record of a tagged connection: %+v", rec)
	}
	want("198.51.100.1:443", "registered")
	if len(registered) != 1 || registered[0] != "tcp 40000 198.51.100.1:443" {
		t.Errorf("registered: %v", registered)
	}
	want("198.51.100.99:443", "") // the mark could not be made: refused, not sent unmarked
	want("192.0.2.1:443", "")     // router's policy gone, kill switch on
	if rec := last(t, r.e); rec.Via != "block" || rec.Error == "" {
		t.Errorf("record of a connection whose router policy is gone: %+v", rec)
	}
	want("192.0.2.129:443", "direct") // router's policy gone, kill switch off
	want("100.64.0.1:443", "direct")  // no router policy named: the router routes by itself
	want("100.64.1.1:443", "")        // a block policy blocks everywhere
	want("8.8.8.8:443", "direct")

	// Away again.
	r.e.SetHome(false, nil)
	want("203.0.113.1:443", "tokyo")
	want("100.64.0.1:443", "nyc")
}
