package engine

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
)

func redirectRig(t *testing.T, set func(*config.Policy), rules ...string) *rig {
	p := config.Policy{ID: 1, Name: "moved", Enabled: true, Tunnels: []string{"tokyo"}, Domains: rules}
	if set != nil {
		set(&p)
	}
	r := newRig(t, []config.Policy{p})
	r.w.dns["new.example"] = []string{"alias.example"}
	r.w.dns["alias.example"] = []string{"192.0.2.80"}
	r.w.dns["old.example"] = []string{"198.51.100.1"}
	return r
}

func asked(r *rig) []string {
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	return slices.Clone(r.w.asked)
}

var kill = func(p *config.Policy) { p.KillSwitch = config.Ptr(true) }

func TestRedirectName(t *testing.T) {
	r := redirectRig(t, nil, "redirect:gone.example;to:new.example")
	since := newest(r.e)
	// The old name does not exist, and nobody is asked for it.
	if a := r.lookup(t, "www.gone.example"); !slices.Equal(a, []string{"192.0.2.80"}) {
		t.Fatalf("addresses: %v", a)
	}
	for _, a := range asked(r) {
		if a != "tokyo new.example" {
			t.Errorf("asked %q", a)
		}
	}
	rec := last(t, r.e, since, "www.gone.example")
	if rec.Verdict.Redirect != "new.example" || rec.Via != "tokyo" || !slices.Equal(rec.Answers, []string{"192.0.2.80"}) {
		t.Errorf("record %+v", rec)
	}
	since = newest(r.e)
	if got, err := r.get(t, "192.0.2.80:443"); err != nil || got != "tokyo:192.0.2.80:443" {
		t.Errorf("connection: %q %v", got, err)
	}
	if rec := last(t, r.e, since, "192.0.2.80:443"); rec.Name != "www.gone.example" || rec.Verdict.Redirect != "new.example" || rec.Via != "tokyo" {
		t.Errorf("record %+v", rec)
	}
}

// A program that knew the old address already, or looked it up elsewhere.
func TestRedirectOldAddress(t *testing.T) {
	r := redirectRig(t, nil, "redirect:old.example;to:new.example", "redirect:203.0.113.0/24;to:192.0.2.90")
	r.e.names.add(netip.MustParseAddr("198.51.100.1"), []string{"old.example"}, time.Hour)
	for dst, want := range map[string]string{
		"198.51.100.1:80": "tokyo:192.0.2.80:80",
		"203.0.113.7:81":  "tokyo:192.0.2.90:81",
		"203.0.114.7:81":  "direct:203.0.114.7:81",
	} {
		if got, err := r.get(t, dst); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", dst, got, err, want)
		}
	}
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("203.0.113.7:99"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("hi"))
	b := make([]byte, 20)
	if n, err := c.Read(b); err != nil || string(b[:n]) != "tokyo:hi" {
		t.Errorf("udp: %q %v", b[:n], err)
	}
}

// Nothing gets past the policy's tunnel: neither the lookup of the new name
// nor the connection.
func TestRedirectKillSwitch(t *testing.T) {
	r := redirectRig(t, kill, "redirect:old.example;to:new.example", "redirect:203.0.113.7;to:new.example")
	r.w.onDial = func() { t.Error("went out directly") }
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeHTTPS} {
		r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "old.example", typ))
	}
	since := newest(r.e)
	if got, err := r.get(t, "203.0.113.7:443"); err == nil {
		t.Errorf("connected: %q", got)
	}
	if rec := last(t, r.e, since, "203.0.113.7:443"); rec.Via != "block" || !strings.Contains(rec.Error, "new.example could not be looked up") {
		t.Errorf("record %+v", rec)
	}
	if a := asked(r); len(a) != 0 {
		t.Errorf("asked %v", a)
	}
}

func TestRedirectAnswers(t *testing.T) {
	r := redirectRig(t, nil, "redirect:old.example;to:new.example", "redirect:addr.example;to:192.0.2.5", "redirect:six.example;to:2001:db8::5",
		"redirect:none.example;to:missing.example", "drop:drop.example", "redirect:drop.example;to:new.example", "!=not.old.example")
	ask := func(name string, typ dnsmessage.Type) (dnsmessage.Message, bool) {
		var m dnsmessage.Message
		resp := r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, name, typ))
		return m, resp != nil && m.Unpack(resp) == nil
	}
	const a, aaaa = dnsmessage.TypeA, dnsmessage.TypeAAAA
	for _, tc := range []struct {
		name string
		typ  dnsmessage.Type
		want int
	}{{"old.example", a, 1}, {"old.example", aaaa, 0}, {"old.example", dnsmessage.TypeHTTPS, 0}, {"addr.example", a, 1}, {"addr.example", aaaa, 0},
		{"six.example", a, 0}, {"six.example", aaaa, 1}, {"none.example", a, 0}} {
		m, ok := ask(tc.name, tc.typ)
		if !ok || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != tc.want || cleanName(m.Questions[0].Name.String()) != tc.name {
			t.Errorf("%s %v: %+v", tc.name, tc.typ, m)
		}
		for _, x := range m.Answers {
			if cleanName(x.Header.Name.String()) != tc.name || x.Header.TTL == 0 || x.Header.TTL > 60 {
				t.Errorf("%s: %+v", tc.name, x)
			}
		}
	}
	for _, s := range asked(r) {
		if strings.HasSuffix(s, " old.example") || strings.HasPrefix(s, "direct") {
			t.Errorf("asked %q", s)
		}
	}
	// Exclusions and drop: rules come first.
	ask("not.old.example", a)
	ask("drop.example", a)
	if s := asked(r); !slices.Contains(s, "direct not.old.example") || !slices.ContainsFunc(s, func(s string) bool { return strings.HasSuffix(s, " drop.example") }) {
		t.Errorf("asked %v", s)
	}
	r.e.names.add(netip.MustParseAddr("192.0.2.200"), []string{"drop.example"}, time.Hour)
	if got, err := r.get(t, "192.0.2.200:80"); err == nil {
		t.Errorf("dropped: %q", got)
	}
	// A new name goes by the rules of its own.
	if got, err := r.get(t, "192.0.2.80:80"); err != nil || got != "tokyo:192.0.2.80:80" {
		t.Errorf("%q %v", got, err)
	}
}

// What refuses addresses goes by the address the rule leads to.
func TestRedirectIntoRefused(t *testing.T) {
	r := redirectRig(t, func(p *config.Policy) { p.Leak.IPv6 = config.LeakIPv6Block },
		"redirect:203.0.113.1;to:192.0.2.9", "drop:cidr:192.0.2.0/28", "redirect:203.0.113.2;to:2001:db8::1", "redirect:203.0.113.3;to:loop.example", "redirect:203.0.113.4;to:192.168.7.9")
	r.w.dns["loop.example"] = []string{"127.0.0.1"}
	for _, dst := range []string{"203.0.113.1:80", "203.0.113.2:80", "203.0.113.3:80"} {
		since := newest(r.e)
		if got, err := r.get(t, dst); err == nil {
			t.Errorf("%s: %q", dst, got)
		}
		if rec := last(t, r.e, since, dst); rec.Via != "block" || rec.Error == "" {
			t.Errorf("%s: %+v", dst, rec)
		}
	}
	// A device on this network is reached as it is, elsewhere by the tunnel.
	if got, err := r.get(t, "203.0.113.4:80"); err != nil || got != "tokyo:192.168.7.9:80" {
		t.Errorf("%q %v", got, err)
	}
	r.e.plat = linkWorld{appWorld{r.w, nil}, netip.MustParsePrefix("192.168.7.0/24")}
	if got, err := r.get(t, "203.0.113.4:80"); err != nil || got != "direct:192.168.7.9:80" {
		t.Errorf("%q %v", got, err)
	}
}

func TestRedirectPauseAndChange(t *testing.T) {
	r := redirectRig(t, nil, "redirect:203.0.113.7;to:new.example")
	if got, err := r.get(t, "203.0.113.7:80"); err != nil || got != "tokyo:192.0.2.80:80" {
		t.Fatalf("%q %v", got, err)
	}
	n := len(asked(r))
	r.get(t, "203.0.113.7:80")
	if len(asked(r)) != n {
		t.Error("looked up again at once")
	}
	r.e.SetPause(Pause{On: true})
	if got, err := r.get(t, "203.0.113.7:80"); err != nil || got != "direct:203.0.113.7:80" {
		t.Errorf("paused: %q %v", got, err)
	}
	r.e.SetPause(Pause{})
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "moved", Enabled: true, Action: config.ActionDirect, Domains: []string{"redirect:203.0.113.7;to:192.0.2.1"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r.e.Set(decide.New(c, nil), nil)
	if got, err := r.get(t, "203.0.113.7:80"); err != nil || got != "direct:192.0.2.1:80" {
		t.Errorf("changed: %q %v", got, err)
	}
}
