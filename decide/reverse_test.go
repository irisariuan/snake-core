package decide

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
)

var rawAddr = netip.MustParseAddr("192.0.2.200")

// reversed is a connection to an address with only a reverse DNS name.
func (m *sim) reversed(names ...string) string {
	return m.e.Decide(Flow{Reverse: names, Dst: rawAddr, Network: "tcp", Port: 443, Sessions: m.s, Opening: true}).Action
}

func TestReverseNames(t *testing.T) {
	for _, c := range []struct {
		name  string
		rules []string
		names []string
		want  string
	}{
		{"with the option", []string{"route[matchreversedns=1]:x.example"}, []string{"a.x.example"}, tun},
		{"any of the names", []string{"route[matchreversedns=1]:x.example"}, []string{"other.example", "x.example"}, tun},
		{"another name", []string{"route[matchreversedns=1]:x.example"}, []string{"other.example"}, direct},
		{"without it", []string{"route:x.example", "x.example"}, []string{"x.example"}, direct},
		{"excluded", []string{"route[matchreversedns=1]:x.example", "!a.x.example"}, []string{"a.x.example"}, direct},
		{"a drop rule without it", []string{"route[matchreversedns=1]:x.example", "drop:x.example"}, []string{"x.example"}, tun},
		{"the condition's own name", []string{"if:c.example;then:route[matchreversedns=1]:x.example"}, []string{"c.example"}, direct},
		{"condition not met", []string{"if:c.example;then:route[matchreversedns=1]:x.example"}, []string{"x.example"}, direct},
		{"else", []string{"if:c.example;then:route:y.example;else:route[matchreversedns=1]:x.example"}, []string{"x.example"}, tun},
		{"the part without it", []string{"if:c.example;then:route[matchreversedns=1]:y.example;finally:route:x.example"}, []string{"x.example"}, direct},
	} {
		if got := newSim(t, c.rules...).reversed(c.names...); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}

	// A name that was looked up counts, not the reverse one.
	m := newSim(t, "route[matchreversedns=1]:x.example")
	if v := m.e.Decide(Flow{Names: []string{"known.example"}, Reverse: []string{"x.example"}, Dst: rawAddr, Network: "tcp", Port: 443}); v.Action != direct {
		t.Errorf("a known name: %+v", v)
	}

	// The connection does not make a condition for the name hold.
	m = newSim(t, "if:c.example;then:route[matchreversedns=1;ttl=5m]:x.example")
	if got := m.reversed("c.example"); got != direct {
		t.Error("the condition's name:", got)
	}
	_, open := m.open("", "c.example")
	if got := m.reversed("x.example"); got != tun {
		t.Error("condition met:", got)
	}
	open.Close()
	m.now = m.now.Add(4 * time.Minute)
	if got := m.reversed("x.example"); got != tun {
		t.Error("within the time:", got)
	}
	m.now = m.now.Add(6 * time.Minute)
	if got := m.reversed("x.example"); got != direct {
		t.Error("after it:", got)
	}
}

// An exclusion ends what the reverse name decided, not what a lookup did.
func TestReverseExcludedLater(t *testing.T) {
	const rule = "route[matchreversedns=1]:**.x.example"
	m := newSim(t, rule)
	raw := func(reverse ...string) string {
		return m.e.Decide(Flow{Reverse: reverse, Dst: m.addr("www.x.example"), Network: "tcp", Port: 443, Sessions: m.s, Opening: true}).Action
	}
	if got := raw("host.x.example"); got != tun {
		t.Error("before:", got)
	}
	m.rules(rule, "!host.x.example")
	if got := raw("host.x.example"); got != direct {
		t.Error("left out:", got)
	}
	m.try("looked up", "", "www.x.example", tun)
	if got := raw(); got != tun {
		t.Error("looked up, no name now:", got)
	}
	if got := raw("host.x.example"); got != tun {
		t.Error("looked up, with the reverse name:", got)
	}
}

// Two names, one left out: what the lookup of the other decided stays, also
// a block. What the reverse name decided for good ends, also after a restart.
func TestReverseExcludedOther(t *testing.T) {
	names := []string{"a.x.example", "www.x.example"}
	for rule, want := range map[string]string{
		"route[matchreversedns=1;ttl=1h]:**.x.example":                   tun,
		"drop[ttl=1h]:www.x.example\nroute[matchreversedns=1]:y.example": block,
	} {
		m := newSim(t, append(strings.Split(rule, "\n"), "!a.x.example")...)
		m.try("looked up", "", "www.x.example", want)
		v := m.e.Decide(Flow{Reverse: names, Dst: m.addr("www.x.example"), Network: "tcp", Port: 443, Sessions: m.s, Opening: true})
		if v.Action != want {
			t.Errorf("%s: %s", rule, v.Action)
		}
	}
	const rule = "route[matchreversedns=1;ttl=-1]:**.x.example"
	m := newSim(t, rule)
	if got := m.reversed(names...); got != tun {
		t.Error("for good:", got)
	}
	saved := m.s.Permanent()
	m.s = NewSessions()
	m.s.Load(saved)
	m.rules(rule, "!a.x.example")
	if got := m.reversed(names...); got != direct || len(saved) != 1 {
		t.Error("left out later:", got, saved)
	}
}

func TestReverseWays(t *testing.T) {
	const rule = "route[matchreversedns=1]:x.example"
	c := config.Default()
	c.Mode = config.ModeConnected
	c.Tunnels = []config.Tunnel{{ID: "own", Type: config.TypeWireGuard, Enabled: true}, {ID: "tohome", Type: config.TypeSnakey, Enabled: true}}
	c.Routers = []config.Router{{Key: "H", Name: "Home", Tunnel: "tohome"}, {Key: "O", Name: "Office"}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "handed on", Enabled: true, Tunnels: []string{"own"}, Domains: []string{rule},
			AtRouters: map[string]config.Place{"H": {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo"}}},
		{ID: 2, Name: "via home", Enabled: true, Action: config.ActionVia, Via: "H", Domains: []string{rule}},
		{ID: 3, Name: "direct", Enabled: true, Action: config.ActionDirect, Domains: []string{rule}},
		{ID: 4, Name: "nets", Enabled: true, Tunnels: []string{"own"}, CIDRs: []string{"198.51.100.0/24"}},
		{ID: 5, Name: "after them", Enabled: true, Tunnels: []string{"own"}, Domains: []string{rule}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(c, nil)
	if len(e.Unsupported) != 2 || !strings.HasPrefix(e.Unsupported[0], "via home: matchreversedns=") || !strings.HasPrefix(e.Unsupported[1], "direct: matchreversedns=") {
		t.Errorf("not applied: %q", e.Unsupported)
	}
	for _, tc := range []struct {
		what, dst, at string
		names         []string
		want          []string
		action        string // with the name
	}{
		{"away", "192.0.2.200", "", nil, []string{"handed on", "after them"}, tun},
		{"a policy takes the address", "198.51.100.7", "", nil, []string{"handed on"}, tun},
		{"at the router", "198.51.100.7", "H", nil, nil, direct},
		{"named", "192.0.2.200", "", []string{"known.example"}, nil, direct},
	} {
		f := Flow{Dst: netip.MustParseAddr(tc.dst), At: tc.at, Names: tc.names, Network: "tcp", Port: 443}
		var got []string
		for _, v := range e.ReverseWays(f) {
			got = append(got, v.PolicyName)
			if v.Action != tun || len(v.Tunnels) != 1 || v.Tunnels[0] != "own" {
				t.Errorf("%s: asks by %+v", tc.what, v)
			}
		}
		if len(got) != len(tc.want) || len(got) > 0 && got[0] != tc.want[0] || len(got) > 1 && got[1] != tc.want[1] {
			t.Errorf("%s: %q, want %q", tc.what, got, tc.want)
		}
		f.Reverse = []string{"x.example"}
		if v := e.Decide(f); v.Action != tc.action {
			t.Errorf("%s: goes %+v", tc.what, v)
		}
	}
	// At the router the name counts for no policy it is handed to.
	if v := e.Decide(Flow{Reverse: []string{"x.example"}, Dst: netip.MustParseAddr("198.51.100.7"), At: "H", Network: "tcp", Port: 443}); v.PolicyName != "nets" {
		t.Errorf("at the router: %+v", v)
	}
}
