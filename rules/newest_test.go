package rules

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// A policy decides the same after the change, for apps that are known.
func TestToNewestMeansTheSame(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	some := func(of []string, n int) (out []string) {
		for _, i := range r.Perm(len(of))[:r.IntN(n+1)] {
			out = append(out, of[i])
		}
		return out
	}
	rules := map[string][]string{
		"":             {"a.example", "drop:b.example", "!x.a.example", "redirect:a.example;to:c.example", "10.0.0.0/8", "port:443:b.example", "app[tag=web]:b.example", "*.c.example", "drop:a.example"},
		"@rules 2\n":   {"a.example", "b.example -> drop", "!x.a.example", "a.example -> redirect(c.example)", "10.0.0.0/8", "port == 443 and b.example", "app(\"Slack\") and b.example", "!app(\"curl\")"},
		"@rules 2.1\n": {"a.example", "b.example -> drop", "!x.a.example", "a.example -> redirect(c.example)", "10.0.0.0/8", "if port == 443 { b.example }", "app(\"Slack\") and b.example", "b.example -> drop, prioritize(2)", "!app(\"curl\")"},
	}
	lists := []config.RuleList{{Name: "One", Domains: []string{"c.example", "drop:y.a.example"}}, {Name: "Two", Domains: []string{"@rules 2.1", "!y.a.example", "b.example -> drop"}}, {Name: "Apps", Domains: []string{"@rules 2.1", "app(\"Slack\") and c.example", "!app(\"/usr/bin/curl\")"}}}
	apps := []config.App{
		{Path: "/Applications/Slack.app/Contents/MacOS/Slack"},
		{Path: "/usr/bin/curl", PID: 42},
		{Path: "/opt/tools/other"},
		{Device: "tv"},
	}
	boxes := []string{"/Applications/Slack.app", "name:Slack", "curl", "folder:/opt/tools", "pid:42", "device:tv", "[tag=web]:name:curl", "re:^/opt/"}
	done, refused := 0, map[string]int{}
	for range 1500 {
		head := []string{"", "@rules 2\n", "@rules 2.1\n"}[r.IntN(3)]
		p := config.Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"a"}, Apps: some(boxes, 2), ExcludeApps: some(boxes[:6], 1), AllTraffic: r.IntN(3) == 0, AllTrafficRules: r.IntN(2) == 0}
		p.Leak.BlockDoT = config.Ptr(true)
		p.Domains = strings.Split(head+strings.Join(some(rules[head], 4), "\n"), "\n")
		p.Lists = some([]string{"One", "Two", "Apps"}, 2)
		if head == "" { // it cannot have lists in Hiss
			p.Lists = some([]string{"One"}, 1)
			if i := slices.Index(p.Domains, "10.0.0.0/8"); i >= 0 {
				p.Domains, p.CIDRs = slices.Delete(p.Domains, i, i+1), []string{"10.0.0.0/8"}
			}
		}
		decides := func(p config.Policy) (*decide.Engine, error) {
			c := config.Default()
			c.Tunnels = []config.Tunnel{{ID: "a", Name: "a"}}
			c.RuleLists = lists
			c.Policies = []config.Policy{p}
			e := decide.New(c, nil)
			if len(e.Unsupported) > 0 {
				return nil, fmt.Errorf("%v", e.Unsupported)
			}
			return e, nil
		}
		was, err := decides(p)
		if err != nil {
			continue
		}
		c := config.Default()
		c.RuleLists = lists
		got, err := ToNewest(c, ToUpgrade{Text: strings.Join(slices.Concat(p.Domains, p.CIDRs), "\n"), Apps: p.Apps, ExcludeApps: p.ExcludeApps, Lists: p.Lists, AllTraffic: p.AllTraffic, AllTrafficRules: p.AllTrafficRules})
		if err != nil {
			refused[err.Error()]++
			continue
		}
		if got.Lost > 0 {
			for _, n := range got.Notes {
				if n.Lost {
					refused[n.Text]++
				}
			}
			continue
		}
		q := p
		q.Domains, q.Apps, q.ExcludeApps, q.CIDRs = strings.Split(got.Text, "\n"), nil, nil, nil
		q.Lists, _ = config.UsedLists(q.Domains)
		if len(q.Lists) != len(p.Lists) {
			t.Fatalf("lists of %+v: %s", p, got.Text)
		}
		is, err := decides(q)
		if err != nil {
			t.Fatalf("%+v\n%s\n%v", p, got.Text, err)
		}
		done++
		told := slices.ContainsFunc(got.Notes, func(n ConvertedNote) bool { return strings.Contains(n.Text, "leak protection is for the apps") }) ||
			slices.Contains(p.Domains, "!app(\"curl\")") // who is left out is so of that too (VERSION-2.2.md)
		for _, a := range apps {
			for _, name := range []string{"a.example", "x.a.example", "y.a.example", "b.example", "z.c.example", "c.example", "d.example", ""} {
				for _, port := range []uint16{80, 443, 853} {
					f := decide.Flow{App: a, Names: []string{name}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: port}
					if name == "" {
						f.Names, f.Dst = nil, netip.MustParseAddr("10.0.0.1")
					}
					if port == 853 && told {
						continue
					}
					v, w := was.Decide(f), is.Decide(f)
					if v.Action != w.Action || v.Matched != w.Matched || v.Redirect != w.Redirect {
						t.Fatalf("%+v\n%s\n%+v\nwas %+v\nis  %+v", p, got.Text, f, v, w)
					}
				}
			}
		}
	}
	t.Log(done, refused)
	if done < 700 {
		t.Errorf("only %d", done)
	}
}

func TestToNewest(t *testing.T) {
	c := config.Default()
	for _, x := range []struct {
		q    ToUpgrade
		want string
	}{
		{ToUpgrade{Apps: []string{"name:Slack"}}, "@place app {\n  app('Slack')\n}\n"},
		{ToUpgrade{Text: "a.example", Tab: "a.example", Apps: []string{"[tag=web]:name:Slack"}}, ""},
	} {
		got, err := ToNewest(c, x.q)
		if err != nil || got.Lost > 0 || !strings.HasPrefix(got.Text, "@rules 2.2\n") || x.want != "" && got.Text != "@rules 2.2\n"+x.want || Check(got.Text, Options{Cursor: -1}).Errors > 0 {
			t.Errorf("%+v: %+v %v", x.q, got, err)
		}
	}
	for _, q := range []ToUpgrade{{Text: "a.example", RulesHere: true}, {Text: "@rules 2.2\na.example"}, {Text: "@rules 2.1\na.example", Tab: "@rules 2\na.example"}, {Text: "a.example", Lists: []string{"gone"}}} {
		if got, err := ToNewest(c, q); err == nil {
			t.Errorf("%+v: %+v", q, got)
		}
	}
}
