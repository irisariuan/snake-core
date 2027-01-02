package decide

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// A policy whose rules only leave apps out is for all others, also in leak protection.
func TestLeftOutOfLeakProtection(t *testing.T) {
	for _, text := range []string{"!app('curl')", "a.example\n!app('curl')", "a.example\nuse list \"O\"", "use list \"O\"", "app('curl') -> exclude, prioritize(3)"} {
		c := config.Default()
		c.Tunnels = []config.Tunnel{{ID: "a", Name: "a"}}
		c.RuleLists = []config.RuleList{{Name: "O", Domains: []string{"@rules 2.1", "!app('curl')"}}}
		p := config.Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"a"}, Leak: config.Leak{BlockDoT: config.Ptr(true)}, Domains: strings.Split("@rules 2.2\n"+text, "\n")}
		p.Lists, _ = config.UsedLists(p.Domains)
		c.Policies = []config.Policy{p}
		e := New(c, nil)
		for path, want := range map[string]string{"/usr/bin/curl": config.ActionDirect, "/usr/bin/ssh": config.ActionBlock} {
			if v := e.Decide(Flow{App: config.App{Path: path}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: 853}); v.Action != want {
				t.Errorf("%s: %s: %+v", text, path, v)
			}
		}
	}
}
