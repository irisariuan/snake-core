package engine

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"golang.org/x/net/dns/dnsmessage"
)

// With blockdns=1 nobody is asked for the blocked name: the answer is "no
// such name", as long as a connection to it would be blocked.
func TestBlockDNS(t *testing.T) {
	policy := func(id int, sites ...string) config.Policy {
		return config.Policy{ID: id, Name: "p", Enabled: true, Tunnels: []string{"tokyo"}, Domains: sites}
	}
	all := policy(2)
	all.AllTraffic = true
	const drop = "drop[blockDNS=true]:ads.example"
	curl := config.App{Path: "/usr/bin/curl"}
	for name, tc := range map[string]struct {
		pols  []config.Policy
		app   config.App
		pause Pause
		want  string // the way of the lookup, "": refused
	}{
		"refused":                       {[]config.Policy{policy(1, drop)}, config.App{}, Pause{}, ""},
		"before a tunnel for all":       {[]config.Policy{policy(1, drop), all}, config.App{}, Pause{}, ""},
		"after a tunnel for all":        {[]config.Policy{all, policy(1, drop)}, config.App{}, Pause{}, "tokyo"},
		"after a plain drop":            {[]config.Policy{policy(1, "drop:ads.example"), policy(2, drop)}, config.App{}, Pause{}, ""},
		"both rules":                    {[]config.Policy{policy(1, "drop:ads.example", drop)}, config.App{}, Pause{}, ""},
		"an expression":                 {[]config.Policy{policy(1, "drop[blockdns=1]:or:(x.example, ads.example)")}, config.App{}, Pause{}, ""},
		"an expression, excepted":       {[]config.Policy{policy(1, "drop[blockdns=1]:and:(~example, not:ads.example)")}, config.App{}, Pause{}, "direct"},
		"left out":                      {[]config.Policy{policy(1, drop, "!ads.example")}, config.App{}, Pause{}, "direct"},
		"another name":                  {[]config.Policy{policy(1, "drop[blockdns=1]:x.example")}, config.App{}, Pause{}, "direct"},
		"switched off":                  {[]config.Policy{policy(1, "drop[blockdns=0]:ads.example")}, config.App{}, Pause{}, "direct"},
		"for one app":                   {[]config.Policy{policy(1, "app:(name:curl):"+drop)}, curl, Pause{}, ""},
		"for another app":               {[]config.Policy{policy(1, "app:(name:curl):"+drop)}, config.App{Path: "/usr/bin/wget"}, Pause{}, "direct"},
		"paused":                        {[]config.Policy{policy(1, drop)}, config.App{}, Pause{On: true}, "direct"},
		"paused, kill switches kept":    {[]config.Policy{policy(1, drop)}, config.App{}, Pause{On: true, KeepKill: true}, "direct"},
		"else: drop, condition not met": {[]config.Policy{policy(1, "if:game.example;then:route:ads.example;else:"+drop)}, config.App{}, Pause{}, ""},
		"then: drop, condition not met": {[]config.Policy{policy(1, "if:game.example;then:"+drop)}, config.App{}, Pause{}, "direct"},
		"a route: rule below":           {[]config.Policy{policy(1, "if:game.example;then:route:x.example;else:"+drop, "route:ads.example")}, config.App{}, Pause{}, "tokyo"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRigWith(t, tc.pols, func(*config.Config) {})
			r.e.SetPause(tc.pause)
			resp := r.e.resolve(tc.app, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "ads.example", dnsmessage.TypeA))
			var m dnsmessage.Message
			if err := m.Unpack(resp); err != nil {
				t.Fatal(err)
			}
			recs := r.e.Records()
			rec := recs[len(recs)-1]
			if tc.want == "" {
				if m.RCode != dnsmessage.RCodeNameError || len(r.w.asked) != 0 {
					t.Errorf("rcode %v, asked %v", m.RCode, r.w.asked)
				}
				if !rec.Lookup || rec.Via != "block" || rec.Name != "ads.example" || rec.Verdict.Policy == 0 || rec.Verdict.Rule == "" {
					t.Errorf("record %+v", rec)
				}
				return
			}
			if want := []string{tc.want + " ads.example"}; m.RCode != dnsmessage.RCodeSuccess || !slices.Equal(r.w.asked, want) {
				t.Errorf("rcode %v, asked %v, want %v", m.RCode, r.w.asked, want)
			}
		})
	}

	// The kill switch policy that a pause leaves alone still refuses.
	p := policy(1, drop)
	p.KillSwitch = config.Ptr(true)
	r := newRigWith(t, []config.Policy{p}, func(*config.Config) {})
	r.e.SetPause(Pause{On: true, KeepKill: true, Until: time.Now().Add(time.Hour)})
	r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "ads.example", dnsmessage.TypeA))
	if len(r.w.asked) != 0 {
		t.Errorf("paused with kill switches kept: asked %v", r.w.asked)
	}
}
