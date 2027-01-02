package decide

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// All Traffic in a policy whose text says for which apps.
func TestAllTrafficByLines(t *testing.T) {
	was := config.NoApps
	defer func() { config.NoApps = was }()
	slack, safari, tv := config.App{Path: "/Applications/Slack.app/Contents/MacOS/Slack"}, config.App{Path: "/Applications/Safari.app/Contents/MacOS/Safari"}, config.App{Device: "tv"}
	// For Slack, Safari, a program that is not known, and a device: t is taken, x
	// blocked, and - neither. Then the same for encrypted DNS: l is leak protection.
	for _, x := range []struct {
		text  string
		rules bool // the other rules are used
		none  bool // no apps are known here
		want  string
	}{
		{"b.example", true, false, "tttt llll"},
		{`@place app {\napp("Slack")\n}`, true, false, "t--- l-l-"},
		{`@place app {\napp("Slack")\n}`, false, false, "t--- l-l-"},
		{`@place app {\napp("Slack")\n}`, true, true, "---- ----"},
		{`!app("Safari")`, true, false, "t-tt l-ll"},
		{`!app("Safari")`, false, false, "t-tt l-ll"},
		{`!app("Safari")`, true, true, "tttt llll"},
		{`app("Slack") and b.example`, true, false, "---- l-l-"},
		{`app("Slack") and b.example`, false, false, "---- ----"},
		{`app("Slack") and b.example`, true, true, "---- ----"},
		{`app("Slack")\na.example -> drop`, true, false, "xxxx llll"},
		{`app("Slack")\na.example -> drop`, false, false, "t--- l-l-"},
		{`@place app {\napp("Slack") and b.example -> redirect(c.example)\n}`, true, true, "---- ----"},
		{`app("Slack") and b.example -> redirect(c.example)`, false, false, "---- ----"},
		{`device("tv")`, true, false, "---t ---l"},
	} {
		config.NoApps = x.none
		c := config.Default()
		c.Tunnels = []config.Tunnel{{ID: "a", Name: "a"}}
		c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"a"}, AllTraffic: true, AllTrafficRules: x.rules,
			Leak: config.Leak{BlockDoT: config.Ptr(true)}, Domains: strings.Split("@rules 2.2\n"+strings.ReplaceAll(x.text, `\n`, "\n"), "\n")}}
		e := New(c, nil)
		got := ""
		for _, port := range []uint16{443, 853} {
			for _, app := range []config.App{slack, safari, {}, tv} {
				if x.none && app.Device == "" {
					app = config.App{}
				}
				v := e.Decide(Flow{App: app, Names: []string{"a.example"}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: port})
				switch {
				case strings.HasPrefix(v.Rule, "leak:"):
					got += "l"
				case v.Action == config.ActionTunnel && port == 443:
					got += "t"
				case v.Action == config.ActionBlock:
					got += "x"
				default:
					got += "-"
				}
			}
			got += " "
		}
		if got != x.want+" " || len(e.Unsupported) > 0 {
			t.Errorf("%+v: %s %v", x, got, e.Unsupported)
		}
		// The networks that the device is on stay out.
		if v := e.Decide(Flow{App: slack, Dst: netip.MustParseAddr("192.168.1.9"), Near: true, Network: "tcp", Port: 80}); v.Matched {
			t.Errorf("%+v takes what is near: %+v", x, v)
		}
	}
}
