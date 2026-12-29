package policysync

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// joining is one link of several: it can sleep before any of its steps.
type joining struct {
	name        string
	cloud, home *Doc // as it read them
	out         *Linked
}

// step reads, or joins and writes at home, or writes in iCloud. Whoever finds
// something else there than it read begins again.
func (l *joining) step(t *testing.T, g *groups) {
	t.Helper()
	switch {
	case l.cloud == nil:
		l.cloud, l.home = g.apple.cloud, g.others.cloud
	case l.out == nil:
		out, err := Link{State: LinkState{}, Cloud: asRead(l.cloud), Home: asRead(l.home), Saved: []string{}, Device: l.name, NewID: g.newID}.Do()
		if err != nil {
			t.Fatal(err)
		}
		if g.others.cloud != l.home {
			l.cloud = nil
			return
		}
		if out.HomeChanged {
			g.others.cloud = out.Home
		}
		if l.out = out; !out.CloudChanged {
			l.cloud, l.out = nil, nil
		}
	default:
		if g.apple.cloud == l.cloud {
			g.apple.cloud = l.out.Cloud
		}
		l.cloud, l.out = nil, nil
	}
}

// Several devices join iCloud and home, each when it likes and with no memory of
// its own. What one device adds is on all in the end, and what one takes out on
// none.
func TestLinksTogether(t *testing.T) {
	for seed := range uint64(12) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(seed, 9))
			g := &groups{apple: &world{}, others: &world{}, knownApple: true, knownHome: true}
			for i := range 5 {
				d := &device{config: settings()}
				if err := d.config.Validate(); err != nil {
					t.Fatal(err)
				}
				w := g.apple
				if i > 2 {
					w = g.others
				}
				w.devices = append(w.devices, d)
			}
			links := []*joining{{name: "a"}, {name: "b"}, {name: "c"}}
			want := set{}
			for i := range 120 {
				w := []*world{g.apple, g.others}[r.IntN(2)]
				d := w.devices[r.IntN(len(w.devices))]
				switch r.IntN(6) {
				case 0:
					name, id := fmt.Sprintf("P%d", i), 1
					for _, p := range d.config.Policies {
						id = max(id, p.ID+1)
					}
					d.config.Policies = append(d.config.Policies, config.Policy{ID: id, Name: name, Enabled: true, Exit: blockID, Domains: []string{name + ".example"}})
					if err := d.config.Validate(); err != nil {
						t.Fatal(err)
					}
					want[name] = true
					g.round(t, w, d)
				case 1:
					if all := d.config.Policies; len(all) > 0 {
						j := r.IntN(len(all))
						delete(want, all[j].Name)
						d.config.Policies = append(all[:j:j], all[j+1:]...)
						g.round(t, w, d)
					}
				case 2:
					g.round(t, w, d)
				default:
					if l := links[r.IntN(3)]; g.apple.cloud != nil {
						l.step(t, g)
					}
				}
			}
			for changed := true; changed; {
				changed = false
				for _, w := range []*world{g.apple, g.others} {
					for _, d := range w.devices {
						changed = g.round(t, w, d) || changed
					}
				}
				for _, l := range links {
					cloud, home := g.apple.cloud, g.others.cloud
					for range 6 {
						l.step(t, g)
					}
					changed = changed || cloud != g.apple.cloud || home != g.others.cloud
				}
			}
			for _, w := range []*world{g.apple, g.others} {
				for i, d := range w.devices {
					has := set{}
					for _, p := range d.config.Policies {
						if !has.insert(p.Name) || !want[p.Name] {
							t.Errorf("device %d has %s", i, p.Name)
						}
					}
					if len(has) < len(want) {
						t.Errorf("device %d has %d of %d", i, len(has), len(want))
					}
				}
			}
		})
	}
}

// Two changes of one thing that did not hear of each other both count, and a
// clash is told once.
func TestHistoryBothChanged(t *testing.T) {
	g, a, o := two(t, bank("a.example"), settings())
	g.knownApple, g.knownHome = true, true
	g.settle(t)
	a.config.Policies[0].Name = "Money"
	o.config.Policies[0].Domains = []string{"b.example"}
	g.link = LinkState{} // another device does it now
	g.settle(t)
	for _, d := range []*device{a, o} {
		if got := policiesOf(d.config); got != "Money b.example" || g.notices > 0 {
			t.Errorf("%s, %d notices", got, g.notices)
		}
	}
	a.config.Policies[0].Domains = []string{"c.example"}
	o.config.Policies[0].Domains = []string{"d.example"}
	g.settle(t)
	if a, o := policiesOf(a.config), policiesOf(o.config); a != o || g.notices != 1 {
		t.Errorf("%s; %s; %d notices", a, o, g.notices)
	}
}

// A copy that was put back at home on purpose is not undone by what iCloud
// knows.
func TestHistoryPutBack(t *testing.T) {
	g, a, o := two(t, bank("a.example"), settings())
	g.knownApple, g.knownHome = true, true
	g.settle(t)
	old := asRead(g.others.cloud)
	old.History.Line = "before"
	o.config.Policies = nil
	g.settle(t)
	if got := policiesOf(a.config); got != "" {
		t.Fatal(got)
	}
	g.others.cloud, g.link, o.state = old, LinkState{}, State{}
	g.settle(t)
	for _, d := range []*device{a, o} {
		if got := policiesOf(d.config); got != "Bank a.example" {
			t.Error(got)
		}
	}
}

func TestHistoryRead(t *testing.T) {
	g, _, _ := two(t, bank("a.example"), settings())
	g.knownApple, g.knownHome = true, true
	g.settle(t)
	data, err := g.others.cloud.Data()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Read(data)
	if err != nil || !d.History.same(g.others.cloud.History) {
		t.Fatal(err, "it reads another history than it wrote")
	}
	for _, bad := range []string{
		`{"writers":["a"],"seen":[],"at":{}}`,
		`{"writers":["a","a"],"seen":[1,2],"at":{}}`,
		`{"writers":["a"],"seen":[0],"at":{}}`,
		`{"writers":["a"],"seen":[1],"at":{"tunnels":{"x":"0.2"}}}`,
		`{"writers":["a"],"seen":[1],"at":{"tunnels":{"x":"1.1"}}}`,
		`{"writers":["a"],"seen":[1],"at":{"tunnels":{"x":3}}}`,
	} {
		if json.Unmarshal([]byte(bad), &History{}) == nil {
			t.Error("it reads", bad)
		}
	}
}
