package policysync

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// joining is one link of several: it can sleep before any of its steps.
type joining struct {
	name        string
	cloud, home *Doc // as it read them
	out         *Linked
	remembers   bool // it has a memory
	state       LinkState
}

// step reads, or joins and writes at home, or writes in iCloud. Whoever finds
// something else there than it read begins again.
func (l *joining) step(t *testing.T, g *groups) {
	t.Helper()
	switch {
	case l.cloud == nil:
		// After an older app only the last one knows what that did.
		if h := g.others.cloud; g.apple.cloud.History != nil || h == nil || h.History == nil || h.History.By == "" || h.History.By == l.name {
			l.cloud, l.home = g.apple.cloud, g.others.cloud
		}
	case l.out == nil:
		out, err := Link{State: l.state, Cloud: asRead(l.cloud), Home: asRead(l.home), Saved: []string{}, Device: l.name, NewID: g.newID}.Do()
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
		if l.remembers {
			l.state = linkStored(t, out.Half)
		}
		if l.out = out; !out.CloudChanged {
			l.cloud, l.out = nil, nil
		}
	default:
		if g.apple.cloud == l.cloud {
			g.apple.cloud = l.out.Cloud
			if l.remembers {
				l.state = linkStored(t, l.out.Done)
			}
		}
		l.cloud, l.out = nil, nil
	}
}

// Several devices join iCloud and home, each when it likes, with no memory of its
// own or, where a device has an older app that takes the history out, with one.
// What one device adds is on all in the end, and what one takes out on none.
func TestLinksTogether(t *testing.T) {
	for seed := range uint64(24) {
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
			older := seed%2 == 1
			links := []*joining{{name: "a", remembers: older}, {name: "b", remembers: older}, {name: "c", remembers: older}}
			round := func(w *world, d *device) bool {
				g.knownApple = !older || d != g.apple.devices[0]
				return g.round(t, w, d)
			}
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
					round(w, d)
				case 1:
					if all := d.config.Policies; len(all) > 0 {
						j := r.IntN(len(all))
						delete(want, all[j].Name)
						d.config.Policies = append(all[:j:j], all[j+1:]...)
						round(w, d)
					}
				case 2:
					round(w, d)
				default:
					if l := links[r.IntN(3)]; g.apple.cloud != nil {
						l.step(t, g)
						// After an older app a change in between can bring something
						// back: none of them knows all.
						for older && l.cloud != nil {
							l.step(t, g)
						}
					}
				}
			}
			for changed := true; changed; {
				changed = false
				for _, w := range []*world{g.apple, g.others} {
					for _, d := range w.devices {
						changed = round(w, d) || changed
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
		`{"writers":["a"],"seen":[1],"at":{},"gone":{"tunnels":{"x":"0.1"}}}`,
	} {
		if json.Unmarshal([]byte(bad), &History{}) == nil {
			t.Error("it reads", bad)
		}
	}
}

// joinedAll are two groups that share these policies, with histories.
func joinedAll(t *testing.T, c *config.Config) (g *groups, a, o *device) {
	t.Helper()
	g, a, o = two(t, c, settings())
	g.knownApple, g.knownHome = true, true
	g.settle(t)
	return g, a, o
}

func blocking(id int, name string) config.Policy {
	return config.Policy{ID: id, Name: name, Enabled: true, Exit: blockID, Domains: []string{strings.ToLower(name) + ".example"}}
}

// One device blocks for all apps from now on, the other lets the policy's apps
// out: a field that was taken out is a change like any other, so it is a clash.
func TestHistoryFieldTakenOut(t *testing.T) {
	for _, atHome := range []bool{false, true} {
		c := bank("a.example")
		c.Policies[0].Apps = []string{"A"}
		g, a, o := joinedAll(t, c)
		all, direct := a, o
		if atHome {
			all, direct = o, a
		}
		all.config.Policies[0].Apps = nil
		direct.config.Policies[0].Apps, direct.config.Policies[0].Exit = []string{"A", "B"}, directID
		g.settle(t)
		for _, d := range []*device{a, o} {
			var got []string
			for _, p := range d.config.Policies {
				got = append(got, fmt.Sprintf("%s %t %s %v", p.Name, p.Enabled, p.Exit, p.Apps))
			}
			// iCloud's version is the one that is used.
			want := []string{"Bank true block []", "Bank (other version) false direct [A B]"}
			if atHome {
				want = []string{"Bank true direct [A B]", "Bank (other version) false block []"}
			}
			if !slices.Equal(got, want) || g.notices != 1 {
				t.Errorf("%q, want %q; %d notices", got, want, g.notices)
			}
		}
	}
}

// What was changed and changed back is no clash with what the others did.
func TestHistoryThereAndBack(t *testing.T) {
	g, a, o := joinedAll(t, bank("a.example"))
	for _, d := range []string{"x.example", "a.example"} {
		o.config.Policies[0].Domains = []string{d}
		g.round(t, g.others, o)
	}
	a.config.Policies[0].Domains = []string{"b.example"}
	g.settle(t)
	if got := policiesOf(o.config); got != "Bank b.example" || g.notices > 0 {
		t.Error(got, g.notices)
	}
}

// Both had the same before anything had a history: the link still knows it.
func TestHistoryBegins(t *testing.T) {
	c := bank("a.example")
	c.Policies = append(c.Policies, blocking(2, "Gone"))
	g, a, o := two(t, c, settings())
	g.settle(t)
	for _, d := range []*Doc{g.apple.cloud, g.others.cloud, g.link.Base, a.state.Base, o.state.Base} {
		d.History = nil
	}
	g.knownHome = true
	a.config.Policies = a.config.Policies[:1]
	o.config.Policies[0].Domains = []string{"new.example"}
	g.settle(t)
	for _, d := range []*device{a, o} {
		if got := policiesOf(d.config); got != "Bank new.example" {
			t.Error(got)
		}
	}
}

// A device whose answer got lost begins again after an app that knows no
// history: it counts anew, not as before.
func TestHistoryCountsOnce(t *testing.T) {
	for _, begins := range []bool{false, true} {
		g, a, o := joinedAll(t, bank("a.example"))
		old, third := &device{config: settings()}, &device{config: settings()}
		for _, d := range []*device{old, third} {
			if err := d.config.Validate(); err != nil {
				t.Fatal(err)
			}
			g.others.devices = append(g.others.devices, d)
		}
		g.settle(t)
		before := o.state
		o.config.Policies = append(o.config.Policies, blocking(8, "First"))
		g.round(t, g.others, o)
		// It kept what Pulled says before it sent the document.
		before.Counted = o.state.Counted
		o.state = before
		g.join(t, 0)
		g.round(t, g.others, old)
		old.config.Policies = append(old.config.Policies, blocking(20, "Old"))
		g.round(t, g.others, old)
		g.others.cloud.History = nil
		if begins {
			// It is there again, by one that has not heard of the first change.
			third.config.Policies = append(third.config.Policies, blocking(30, "Third"))
			g.round(t, g.others, third)
		}
		o.config.Policies = append(o.config.Policies, blocking(9, "Second"))
		g.settle(t)
		want := "Bank a.example; First first.example; Old old.example; Second second.example"
		if begins {
			want += "; Third third.example"
		}
		if got := policiesOf(a.config); got != want {
			t.Error(got)
		}
	}
}

// What a link remembers does not count once another one joined the two: it would
// hide that both changed something.
func TestHistoryOldMemory(t *testing.T) {
	g, a, o := joinedAll(t, bank("a.example"))
	old := g.link
	g.linkName, g.link = "another", LinkState{}
	a.config.Policies[0].Exit = directID
	g.settle(t)
	a.config.Policies[0].Exit = blockID
	o.config.Exits = append(o.config.Exits, config.Exit{ID: "q", Name: "Q", Kind: config.ExitDirect})
	o.config.Policies[0].Exit = "q"
	if err := o.config.Validate(); err != nil {
		t.Fatal(err)
	}
	g.linkName, g.link = "", old
	g.settle(t)
	for _, d := range []*device{a, o} {
		if p := d.config.Policies; len(p) != 2 || p[0].Exit != blockID || !p[0].Enabled || p[1].Enabled || g.notices != 1 {
			t.Errorf("%+v, %d notices", p, g.notices)
		}
	}
}

// A tunnel that was saved at home first is the same one when iCloud gets it.
func TestHistoryTunnelLater(t *testing.T) {
	g, a, o := two(t, settings(), withTunnel(t, bank("a.example"), "Office"))
	g.knownApple, g.knownHome = true, true
	o.saves("Office")
	g.settle(t)
	a.config.Tunnels = append(a.config.Tunnels, config.Tunnel{ID: "t-Office", Name: "Office", Type: config.TypeWireGuard, Conf: "secret", Enabled: true})
	a.config.Exits = append(a.config.Exits, config.Exit{ID: "n", Name: "New", Tunnels: []string{"t-Office"}})
	a.config.Policies = append(a.config.Policies, config.Policy{ID: 77, Name: "N", Enabled: true, Exit: "n", Domains: []string{"n.example"}})
	if err := a.config.Validate(); err != nil {
		t.Fatal(err)
	}
	a.saves("Office")
	g.settle(t)
	if n := len(g.others.cloud.Tunnels); n != 1 {
		t.Errorf("%d tunnels", n)
	}
	for _, d := range []*device{a, o} {
		for _, e := range d.config.Exits {
			if !slices.Equal(e.Tunnels, []string{"t-Office"}) {
				t.Errorf("%s uses %v", e.Name, e.Tunnels)
			}
		}
	}
}

func TestHistoryOddName(t *testing.T) {
	c := bank("a.example")
	c.Folders = []config.Folder{{Name: "a" + apartBy + "b"}, {Name: "a\x1e1b"}}
	g, a, o := joinedAll(t, c)
	if len(o.config.Folders) != 2 {
		t.Fatal(o.config.Folders)
	}
	a.config.Folders = nil
	g.settle(t)
	if len(o.config.Folders) != 0 {
		t.Error(o.config.Folders)
	}
}
