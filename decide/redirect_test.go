package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func TestRedirectVerdict(t *testing.T) {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "blocks", Enabled: true, Action: config.ActionBlock, Domains: []string{"redirect:blocked.example;to:x.example"}},
		{ID: 2, Name: "app", Enabled: true, Tunnels: []string{"t"}, Apps: []string{"name:curl"}, Domains: []string{
			"a.example", "session:s.example", "app:(name:curl):redirect:own.example;to:mine.example", "redirect:own.example;to:all.example", "redirect:a.example;to:b.example", "redirect:s.example;to:192.0.2.1", "!no.a.example"}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(c, nil)
	curl := config.App{Path: "/usr/bin/curl"}
	dst := netip.MustParseAddr("203.0.113.1")
	for _, tc := range []struct {
		app    config.App
		names  []string
		action string
		to     string
	}{
		{curl, []string{"a.example"}, config.ActionTunnel, "b.example"},
		{curl, []string{"s.example"}, config.ActionTunnel, "192.0.2.1"},
		{curl, []string{"own.example"}, config.ActionTunnel, "mine.example"}, // the app's own first
		{curl, []string{"no.a.example"}, config.ActionDirect, ""},
		{curl, []string{"c.example", "a.example"}, config.ActionTunnel, ""}, // by an alias: routed, not led
		{curl, []string{"other.example"}, config.ActionDirect, ""},          // only the sites, not the whole app
		{config.App{Path: "/usr/bin/wget"}, []string{"a.example"}, config.ActionDirect, ""},
		{curl, []string{"blocked.example"}, config.ActionBlock, ""},
	} {
		v := e.Decide(Flow{App: tc.app, Names: tc.names, Dst: dst, Network: "tcp", Port: 443})
		if v.Action != tc.action || v.Redirect != tc.to {
			t.Errorf("%v: %+v", tc.names, v)
		}
	}
}
