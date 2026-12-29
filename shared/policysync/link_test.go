package policysync

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// groups are two groups of devices and the link between them.
type groups struct {
	apple, others *world
	link          LinkState
	ids           int
	notices       int
	// known: the devices of each group write the history.
	knownApple, knownHome bool
	linkName              string
}

func newGroups(seed uint64) *groups {
	r := rand.New(rand.NewPCG(seed, 5))
	return &groups{apple: newWorld(r), others: newWorld(r)}
}

func (g *groups) newID() string { g.ids++; return fmt.Sprintf("id-%020d", g.ids) }

// round has the device sync with its group. It says whether anything changed.
func (g *groups) round(t *testing.T, w *world, d *device) bool {
	t.Helper()
	in := Round{Config: d.config, State: stored(d.state), Cloud: asRead(w.cloud), OwnSwitches: d.ownSwitches, OwnDNS: d.ownDNS, NewID: g.newID, History: w == g.apple && g.knownApple || w == g.others && g.knownHome,
		Removing: d.removing, Taking: d.taking, Wished: d.wished, Shares: d.shares, Key: "k"}
	if d.safe != nil {
		in.Safe = d.safe
	}
	in.State.Here = slices.Concat(in.State.Here, d.staying)
	r, err := in.Do()
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(d.config)
	c := clone(r.Config)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(c)
	if r.VaultProblem != nil {
		t.Fatal(r.VaultProblem)
	}
	d.wished, d.shares = nil, nil
	d.config, d.state, d.removing, d.taking, d.staying = c, r.Done, nil, nil, nil
	if r.Uploads {
		w.cloud = r.Doc
		if w == g.apple && !g.knownApple {
			w.cloud.History = nil // as an app that does not know it
		}
	}
	return r.Uploads || string(before) != string(after)
}

// join does a round of the link. stop: 1: nothing arrives, 2: only what is for
// the home device, 3: and the link does not even know that it did.
func (g *groups) join(t *testing.T, stop int) bool {
	t.Helper()
	if g.apple.cloud == nil {
		return false
	}
	cloud, home := asRead(g.apple.cloud), asRead(g.others.cloud)
	before, _ := json.Marshal([]any{cloud, home, g.link})
	saved := []string{}
	if v := cloud.Vault; v != nil && !v.isRemoved() {
		there, err := readVault(v.Data)
		if err != nil {
			t.Fatal(err)
		}
		saved = append(saved, sorted(there.Tunnels)...)
	}
	l, err := Link{State: g.link, Cloud: cloud, Home: home, Saved: saved, Safe: openSafe{"k"}, Device: "the link" + g.linkName, NewID: g.newID}.Do()
	if err != nil {
		t.Fatal(err)
	}
	if after, _ := json.Marshal([]any{cloud, home, g.link}); string(before) != string(after) {
		t.Fatal("the link changed what it was given")
	}
	if stop == 1 {
		return true
	}
	if l.HomeChanged {
		g.others.cloud = l.Home
	}
	if stop == 3 {
		return true
	}
	g.link = linkStored(t, l.Half)
	if stop == 2 {
		return true
	}
	if l.CloudChanged {
		g.apple.cloud = l.Cloud
		if !g.knownApple {
			l.Cloud.History = nil
		}
	}
	g.link = linkStored(t, l.Done)
	g.notices += len(l.Notices)
	return l.CloudChanged || l.HomeChanged
}

func linkStored(t *testing.T, s LinkState) (out LinkState) {
	t.Helper()
	data, err := json.Marshal(s)
	if err == nil {
		err = json.Unmarshal(data, &out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// settle syncs until nothing changes any more.
func (g *groups) settle(t *testing.T) {
	t.Helper()
	for range 12 {
		changed := false
		for _, w := range []*world{g.apple, g.others} {
			for _, d := range w.devices {
				changed = g.round(t, w, d) || changed
			}
		}
		if !g.join(t, 0) && !changed {
			return
		}
	}
	t.Fatal("it never settles")
}

func contents(t *testing.T, d *Doc) string {
	t.Helper()
	d = d.bare()
	d.History = nil
	b, err := json.MarshalIndent(d, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Whatever happens in the two groups, and wherever the link stops, in the end
// both share the same.
func TestLinkSettles(t *testing.T) {
	for seed := range uint64(60) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			g, saving := newGroups(seed), seed%2 == 1
			g.knownApple, g.knownHome = seed%3 == 2, seed%3 > 0
			for step := range 40 {
				w := g.apple
				if g.apple.is(50) {
					w = g.others
				}
				w.step = step + 1
				d := *pick(w.dice, w.devices)
				for range w.IntN(3) {
					w.edit(d)
				}
				if saving {
					w.save(d)
				}
				if w.cloud != nil {
					w.old = append(w.old, w.cloud)
				}
				if w.is(3) && len(w.old) > 0 {
					w.cloud = *pick(w.dice, w.old)
				}
				g.round(t, w, d)
				if w.is(40) {
					g.join(t, max(0, w.IntN(8)-4))
				}
			}
			g.settle(t)
			home, only, names := g.others.cloud, set{}, []string(nil)
			if home.Vault != nil {
				l := Link{Safe: openSafe{"k"}, Saved: append([]string{}, home.Elsewhere...)}
				var err error
				if only, names, err = l.onlyAtHome(home, nil); err != nil {
					t.Fatal(err)
				}
			}
			for _, e := range g.apple.cloud.Exits {
				if e.share() != ShareAll && slices.ContainsFunc(e.texts("tunnels"), func(ref string) bool { return only[ref] }) {
					t.Errorf("iCloud names a tunnel that is only at home: %v", e)
				}
			}
			home = home.without(only).tidied()
			home.hideNames(names, g.apple.cloud, g.apple.cloud)
			if a, b := contents(t, g.apple.cloud), contents(t, home); a != b {
				t.Fatalf("the groups differ:\n%s", difference(a, b))
			}
			for u := range g.others.cloud.Moved {
				if strings.Contains(contents(t, g.others.cloud), `"`+u+`"`) {
					t.Errorf("the old id %s is still there", u)
				}
			}
		})
	}
}

// tidied has only the tunnels that something uses.
func (d *Doc) tidied() *Doc {
	used := d.usedTunnels()
	maps.DeleteFunc(d.Tunnels, func(ref string, _ Tunnel) bool { return !used[ref] })
	return d
}

// save has the device save some of its tunnels where it syncs, or no longer.
func (w *world) save(d *device) {
	if d.safe == nil {
		if w.is(70) {
			return
		}
		d.saves()
	}
	if t := pick(w.dice, d.config.Tunnels); t != nil {
		if slices.Contains(d.state.Saved, t.ID) {
			if w.is(20) {
				d.state.Saved = filter(d.state.Saved, func(id string) bool { return id != t.ID })
			}
		} else if w.is(50) {
			d.state.Saved, d.wished = append(d.state.Saved, t.ID), append(d.wished, t.ID)
		}
	}
	if e := pick(w.dice, d.config.Exits); e != nil && w.is(15) {
		d.shares = map[string]Share{e.UID: Share(w.of(string(ShareSaved), string(ShareNone), string(ShareAll)))}
	}
}

// two are groups of one device each, with these policies.
func two(t *testing.T, apple, other *config.Config) (g *groups, a, o *device) {
	t.Helper()
	g = &groups{apple: &world{}, others: &world{}}
	a, o = &device{config: apple}, &device{config: other}
	for _, d := range []*device{a, o} {
		if err := d.config.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	g.apple.devices, g.others.devices = []*device{a}, []*device{o}
	return g, a, o
}

func policiesOf(c *config.Config) string {
	var out []string
	for _, p := range c.Policies {
		out = append(out, p.Name+" "+strings.Join(p.Domains, ","))
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

func bank(domains ...string) *config.Config {
	c := settings()
	c.Policies = []config.Policy{{ID: 1, Name: "Bank", Enabled: true, Exit: blockID, Domains: domains}}
	return c
}

// What one group takes out stays out, also when the link stops halfway and the
// others change something meanwhile.
func TestLinkBringsNothingBack(t *testing.T) {
	for stop := range 3 {
		g, a, o := two(t, bank("a.example", "b.example"), settings())
		g.settle(t)
		if got := policiesOf(o.config); got != "Bank a.example,b.example" {
			t.Fatal(got)
		}
		a.config.Policies[0].Domains = []string{"a.example"}
		g.round(t, g.apple, a)
		o.config.Policies = append(o.config.Policies, config.Policy{ID: 9, Name: "Video", Exit: directID, Domains: []string{"v.example"}})
		if err := o.config.Validate(); err != nil {
			t.Fatal(err)
		}
		g.round(t, g.others, o)
		g.join(t, stop)
		// Twice the same field, and one that is only at home so far is deleted.
		a.config.Policies[0].Domains = []string{"c.example"}
		g.round(t, g.apple, a)
		g.settle(t)
		for _, d := range []*device{a, o} {
			if got := policiesOf(d.config); got != "Bank c.example; Video v.example" {
				t.Errorf("stopped at %d: %s", stop, got)
			}
		}
		if g.notices > 0 {
			t.Errorf("stopped at %d: a clash of its own changes", stop)
		}
		o.config.Policies = nil
		g.settle(t)
		if got := policiesOf(a.config); got != "" {
			t.Errorf("stopped at %d: still there: %s", stop, got)
		}
	}
}

// What both groups made is there once, and what only one device has for it
// stays with it.
func TestLinkTwins(t *testing.T) {
	make := func(tunnel string) *config.Config {
		c := bank("a.example")
		c.Tunnels = []config.Tunnel{{ID: tunnel, Name: "Office", Type: config.TypeWireGuard, Conf: "x", Enabled: true}}
		c.Exits = []config.Exit{{ID: "e", Name: "Work", Tunnels: []string{tunnel}}}
		c.Policies[0].Exit = "e"
		c.Profiles = []config.Profile{{ID: 3, Name: "Home", Policies: []int{1}}}
		return c
	}
	g, a, o := two(t, make("t1"), make("t2"))
	o.config.Policies[0].Domains = append(o.config.Policies[0].Domains, "mine.example")
	o.config.Policies[0].RulesHere = &config.RulesHere{Domains: []string{"mine.example"}}
	// Each group syncs before they meet.
	g.round(t, g.apple, a)
	g.round(t, g.others, o)
	id := o.config.Policies[0].ID
	g.settle(t)
	for _, d := range []*device{a, o} {
		c := d.config
		if len(c.Policies) != 1 || len(c.Exits) != 1 || len(c.Profiles) != 1 || len(c.Exits[0].Tunnels) != 1 || len(c.Exits[0].Missing) > 0 {
			b, _ := json.MarshalIndent(c, "", " ")
			t.Fatalf("%s", b)
		}
	}
	if p := o.config.Policies[0]; p.ID != id || p.UID != a.config.Policies[0].UID || policiesOf(o.config) != "Bank a.example,mine.example" {
		t.Errorf("%+v", p)
	}
	if o.config.Exits[0].Tunnels[0] != "t2" || policiesOf(a.config) != "Bank a.example" {
		t.Errorf("%+v %s", o.config.Exits[0], policiesOf(a.config))
	}
	// One that slept through it, too.
	if len(g.others.cloud.Moved) == 0 || g.apple.cloud.Moved != nil {
		t.Error("only the home device's document says what moved")
	}
}

// withTunnel has the policy of c use an exit with a tunnel.
func withTunnel(t *testing.T, c *config.Config, name string, more ...string) *config.Config {
	t.Helper()
	c.Exits = []config.Exit{{ID: "e", Name: "Work"}}
	for _, n := range append([]string{name}, more...) {
		c.Tunnels = append(c.Tunnels, config.Tunnel{ID: "t-" + n, Name: n, Type: config.TypeWireGuard, Conf: "secret " + n, Enabled: true})
		c.Exits[0].Tunnels = append(c.Exits[0].Tunnels, "t-"+n)
	}
	c.Policies[0].Exit = "e"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

// saves has the device save these tunnels where it syncs.
func (d *device) saves(names ...string) {
	d.safe = openSafe{"k"}
	if d.state.Vault == nil {
		d.state.Vault = &VaultState{Fresh: true}
	}
	for _, n := range names {
		d.state.Saved = append(d.state.Saved, "t-"+n)
		d.wished = append(d.wished, "t-"+n)
	}
}

func tunnelsIn(t *testing.T, d *Doc) string {
	t.Helper()
	if d.Vault == nil {
		return "none"
	}
	if d.Vault.isRemoved() {
		return "removed"
	}
	v, err := readVault(d.Vault.Data)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range v.Tunnels {
		out = append(out, f.text("name"))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func namesIn(d *Doc) string {
	var out []string
	for _, ref := range d.Exits[0].texts("tunnels") {
		out = append(out, d.Tunnels[ref].Name)
	}
	return strings.Join(out, " ")
}

// The tunnels that Apple devices save in iCloud do not go to the home device, and
// the others leave their names in the exits.
func TestLinkLeavesTheVault(t *testing.T) {
	g, a, o := two(t, withTunnel(t, bank("a.example"), "Office"), settings())
	a.saves("Office")
	g.settle(t)
	if got := tunnelsIn(t, g.others.cloud); got != "none" {
		t.Fatal("the home device has", got)
	}
	before := g.apple.cloud.Vault
	o.config.Policies[0].Domains = []string{"b.example"}
	g.settle(t)
	if got := namesIn(g.apple.cloud); got != "Office" || !g.apple.cloud.Vault.same(before) {
		t.Error("the exit lost its tunnel:", got)
	}
	if m := o.config.Exits[0].Missing; len(m) != 1 || m[0].Name != "Office" {
		t.Errorf("missing: %v", m)
	}
	// Taken out of iCloud: that is no word about the tunnels at home.
	d := g.apple.cloud.clone()
	d.Vault = removed()
	d.Count++
	g.apple.cloud = d
	g.settle(t)
	if got := tunnelsIn(t, g.others.cloud); got != "none" || g.others.cloud.Elsewhere != nil {
		t.Error(got, g.others.cloud.Elsewhere)
	}
}

// Each group saves tunnels of its own: they stay apart, also in an exit that both
// have, and iCloud does not hear the names of those at home.
func TestLinkTwoVaults(t *testing.T) {
	g, a, o := two(t, withTunnel(t, bank("a.example"), "Office"), settings())
	second := &device{config: settings()}
	if err := second.config.Validate(); err != nil {
		t.Fatal(err)
	}
	second.saves()
	g.others.devices = append(g.others.devices, second)
	a.saves("Office")
	g.settle(t)

	o.config.Tunnels = []config.Tunnel{{ID: "t-Attic", Name: "Attic", Type: config.TypeWireGuard, Conf: "secret Attic", Enabled: true}}
	o.config.Exits[0].Tunnels = []string{"t-Attic"}
	if err := o.config.Validate(); err != nil {
		t.Fatal(err)
	}
	o.saves("Attic")
	check := func(what, atHome string) {
		t.Helper()
		g.settle(t)
		if c, h := tunnelsIn(t, g.apple.cloud), tunnelsIn(t, g.others.cloud); c != "Office" || h != atHome {
			t.Errorf("%s: in iCloud %q, at home %q", what, c, h)
		}
		if got := contents(t, g.apple.cloud); strings.Contains(got, "Attic") {
			t.Errorf("%s: iCloud knows of the one at home:\n%s", what, got)
		}
		if got := namesIn(g.apple.cloud); got != "Office" {
			t.Errorf("%s: iCloud's exit has %q", what, got)
		}
		if len(a.config.Tunnels) != 1 || len(a.config.Exits[0].Tunnels) != 1 {
			t.Errorf("%s: the Mac has %v", what, a.config.Exits[0])
		}
	}
	check("saved at home", "Attic")
	if len(second.config.Tunnels) != 1 || len(second.config.Exits[0].Tunnels) != 1 || len(second.config.Exits[0].Missing) != 1 {
		t.Errorf("the second device has %+v, %+v", second.config.Tunnels, second.config.Exits)
	}
	if got := namesIn(g.others.cloud); !strings.Contains(got, "Attic") || !strings.Contains(got, "Office") {
		t.Error("the exit at home has", got)
	}
	if slices.Contains(g.others.cloud.Exits[0].texts(ownTunnels), atHome) || !slices.Contains(g.apple.cloud.Exits[0].texts(ownTunnels), atHome) {
		t.Error("the marks:", g.others.cloud.Exits[0], g.apple.cloud.Exits[0])
	}

	a.config.Exits[0].Name = "Jobs"
	check("changed in iCloud", "Attic")
	if second.config.Exits[0].Name != "Jobs" || len(second.config.Exits[0].Tunnels) != 1 {
		t.Errorf("%+v", second.config.Exits)
	}
	second.config.Policies[0].Domains = []string{"c.example"}
	check("changed at home", "Attic")
	second.config.Tunnels, second.config.Exits[0].Tunnels = nil, nil
	if err := second.config.Validate(); err != nil {
		t.Fatal(err)
	}
	check("deleted at home", "")
	if slices.Contains(g.apple.cloud.Exits[0].texts(ownTunnels), atHome) && len(o.config.Exits[0].Tunnels) == 0 {
		t.Error("iCloud's exit still waits for a tunnel at home")
	}
}

// What both groups saved, each for itself, is one tunnel in the exits.
func TestLinkSameTunnelInBoth(t *testing.T) {
	g, a, o := two(t, withTunnel(t, bank("a.example"), "Office"), withTunnel(t, bank("a.example"), "Office"))
	a.saves("Office")
	o.saves("Office")
	g.settle(t)
	if c, h := tunnelsIn(t, g.apple.cloud), tunnelsIn(t, g.others.cloud); c != "Office" || h != "Office" {
		t.Errorf("in iCloud %q, at home %q", c, h)
	}
	for _, d := range []*Doc{g.apple.cloud, g.others.cloud} {
		if len(d.Exits) != 1 || namesIn(d) != "Office" || len(d.Tunnels) != 1 {
			t.Error(contents(t, d))
		}
	}
	for _, d := range []*device{a, o} {
		if len(d.config.Tunnels) != 1 || len(d.config.Exits[0].Tunnels) != 1 || len(d.config.Exits[0].Missing) != 0 {
			t.Errorf("%+v", d.config.Exits)
		}
	}
}

// Without a word about iCloud's tunnels the link does nothing.
func TestLinkNeedsSaved(t *testing.T) {
	d := &Doc{Format: Format, ID: "a", Vault: &Sealed{Key: "k", Data: []byte("x")}}
	if _, err := (Link{Cloud: d, NewID: func() string { return "n" }}).Do(); err != ErrNoSaved {
		t.Error(err)
	}
}

// An older copy on one side, or a document begun anew, deletes nothing.
func TestLinkOldCopy(t *testing.T) {
	g, a, o := two(t, bank("a.example"), settings())
	g.settle(t)
	old := g.others.cloud
	a.config.Policies = append(a.config.Policies, config.Policy{ID: 8, Name: "Video", Exit: directID, Domains: []string{"v.example"}})
	if err := a.config.Validate(); err != nil {
		t.Fatal(err)
	}
	g.settle(t)
	g.others.cloud = old
	g.settle(t)
	if got := policiesOf(o.config); got != "Bank a.example; Video v.example" {
		t.Error(got)
	}
	g.others.cloud = nil
	g.others.devices = nil
	g.settle(t)
	if len(g.others.cloud.Policies) != 2 || len(a.config.Policies) != 2 {
		t.Errorf("%v", g.others.cloud.Policies)
	}
}

// The devices at home remember that the tunnels were taken out of iCloud. A
// document there without a word about it is no reason to go on and on.
func TestLinkVaultGone(t *testing.T) {
	g, _, _ := two(t, bank("a.example"), settings())
	g.settle(t)
	d := g.apple.cloud.clone()
	d.Vault = removed()
	d.Count++
	g.apple.cloud = d
	g.settle(t)
	fresh := g.apple.cloud.clone()
	fresh.ID, fresh.Count, fresh.Vault = "another", 1, nil
	g.apple.cloud, g.apple.devices[0].state = fresh, State{}
	g.settle(t)
}

// An iPhone that was away does not delete what it had put in iCloud, only because
// an older copy came back there and the link was first to write on it.
func TestLinkOldCopySleeper(t *testing.T) {
	for _, stop := range []int{0, 2} {
		g, a, _ := two(t, bank("a.example"), settings())
		g.settle(t)
		phone := &device{config: settings()}
		if err := phone.config.Validate(); err != nil {
			t.Fatal(err)
		}
		g.round(t, g.apple, phone)
		old := g.apple.cloud.clone()
		old.Count--
		old.Policies[0]["domains"] = []any{"old.example"}
		phone.config.Policies = append(phone.config.Policies, config.Policy{ID: 7, Name: "Secret", Exit: blockID, Domains: []string{"s.example"}})
		if err := phone.config.Validate(); err != nil {
			t.Fatal(err)
		}
		g.round(t, g.apple, phone)
		g.apple.cloud = old
		g.join(t, stop)
		g.join(t, 0)
		for i := range 5 {
			a.config.Policies[0].Domains = []string{fmt.Sprint(i, ".example")}
			g.round(t, g.apple, a)
		}
		g.apple.devices = append(g.apple.devices, phone)
		g.settle(t)
		if got := policiesOf(phone.config); !strings.Contains(got, "Secret") {
			t.Errorf("stopped at %d: %s", stop, got)
		}
	}
}

// A policy that runs by the default profile of one group runs in the other
// group's profiles too, whichever group it is.
func TestLinkProfiles(t *testing.T) {
	for _, swapped := range []bool{false, true} {
		x, y := bank("a.example"), settings()
		x.Policies[0].Enabled = false
		x.Profiles = []config.Profile{{ID: 3, Name: "Usual", Policies: []int{1}}}
		x.DefaultProfile, x.ProfileSwitches, y.ProfileSwitches = 3, true, true
		y.Profiles = []config.Profile{{ID: 4, Name: "Travel"}}
		if swapped {
			x, y = y, x
		}
		g, a, _ := two(t, x, y)
		g.settle(t)
		for _, p := range a.config.Profiles {
			if len(p.Policies) != 1 {
				t.Errorf("swapped %v: %s has %v", swapped, p.Name, p.Policies)
			}
		}
	}
}

func TestReadMoved(t *testing.T) {
	d := (&Doc{Format: Format, ID: "d"}).clone()
	for old, id := range map[string]string{"": "a", "a": "", "b": directID, blockID: "c"} {
		d.Moved = map[string]string{old: id}
		data, err := d.Data()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Read(data); err == nil {
			t.Errorf("%q: %q is taken", old, id)
		}
	}
}

// Both saved the tunnel, and each uses it in an exit of its own: the exits have it
// on all devices, also where another one stands for it.
func TestLinkSameTunnelTwoExits(t *testing.T) {
	g, a, o := two(t, settings(), settings())
	second := &device{config: settings()}
	if err := second.config.Validate(); err != nil {
		t.Fatal(err)
	}
	g.others.devices = append(g.others.devices, second)
	use := func(d *device, exit string) {
		t.Helper()
		id := d.config.Tunnels[0].ID
		d.config.Exits = append(d.config.Exits, config.Exit{ID: "x-" + exit, Name: exit, Tunnels: []string{id}})
		d.config.Policies = append(d.config.Policies, config.Policy{ID: 50 + len(exit), Name: exit, Enabled: true, Exit: "x-" + exit, Domains: []string{exit + ".example"}})
		if err := d.config.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	office := config.Tunnel{ID: "t-Office", Name: "Office", Type: config.TypeWireGuard, Conf: "secret", Enabled: true}
	a.config.Tunnels = []config.Tunnel{office}
	a.saves("Office")
	g.settle(t)
	o.config.Tunnels = []config.Tunnel{office}
	o.saves("Office")
	use(o, "Pc")
	g.round(t, g.others, o)
	// It has its own under another name in the place of that one.
	g.round(t, g.others, second)
	second.config.Tunnels = []config.Tunnel{{ID: "mine", Name: "My own", Type: config.TypeWireGuard, Conf: "mine", Enabled: true}}
	if err := second.config.Validate(); err != nil {
		t.Fatal(err)
	}
	for ref := range g.others.cloud.Tunnels {
		second.config.Exits[0].Tunnels, second.config.Exits[0].Missing = []string{"mine"}, nil
		second.state.Links, second.state.Picked = map[string]string{ref: "mine"}, map[string]string{ref: "mine"}
	}
	g.round(t, g.others, second)
	use(a, "Mac")
	g.settle(t)
	for i, d := range []*device{a, o, second} {
		if len(d.config.Exits) != 2 {
			t.Fatal(i, d.config.Exits)
		}
		for _, e := range d.config.Exits {
			if len(e.Tunnels) != 1 || len(e.Missing) != 0 {
				t.Errorf("device %d: %+v", i, e)
			}
		}
	}
}

// An exit that is called after a tunnel at home has no name in iCloud, and keeps
// the one that it has there.
func TestLinkHidesNames(t *testing.T) {
	c := withTunnel(t, bank("a.example"), "Attic")
	c.Exits[0].Name = "Attic"
	g, a, o := two(t, settings(), c)
	o.saves("Attic")
	g.settle(t)
	hidden := func(what, home string) {
		t.Helper()
		if got := contents(t, g.apple.cloud); strings.Contains(got, "Attic") {
			t.Errorf("%s: iCloud knows of it:\n%s", what, got)
		}
		if got := g.others.cloud.Exits[0].text("name"); got != home || o.config.Exits[0].Name != home {
			t.Errorf("%s: it is called %q at home and %q", what, got, o.config.Exits[0].Name)
		}
	}
	hidden("new", "Attic")
	a.config.Policies[0].Domains = []string{"b.example"}
	g.settle(t)
	hidden("another change", "Attic")
	a.config.Exits[0].Name = "Work"
	g.settle(t)
	hidden("named", "Work")
	o.config.Exits[0].Name = "Attic 2"
	g.settle(t)
	hidden("back", "Attic 2")
	if got := a.config.Exits[0].Name; got != "Work" {
		t.Error(got)
	}
}

func TestLinkVaultClosed(t *testing.T) {
	g, _, o := two(t, settings(), withTunnel(t, bank("a.example"), "Attic"))
	o.saves("Attic")
	g.round(t, g.others, o)
	home := g.others.cloud.clone()
	home.Vault = &Sealed{Key: "other", Data: []byte("x")}
	l := Link{Cloud: &Doc{Format: Format, ID: "c", Count: 1}, Home: home, Safe: openSafe{"k"}, NewID: g.newID}
	if _, err := l.Do(); !errors.Is(err, errNoKey) || !errors.Is(err, ErrTunnelsClosed) {
		t.Error(err)
	}
	l.Anew = true
	out, err := l.Do()
	if err != nil || out.Home.Vault != nil || namesIn(out.Home) != "Attic" || len(out.Cloud.Exits) != 1 {
		t.Fatal(out, err)
	}
	if got := contents(t, out.Cloud); strings.Contains(got, "Attic") {
		t.Error(got)
	}
}

// iCloud no longer shares the whole list of an exit, while the home device got one
// more in it.
func TestLinkSharesLess(t *testing.T) {
	for _, less := range []Share{ShareSaved, ShareNone} {
		g, a, o := two(t, settings(), withTunnel(t, bank("a.example"), "Office"))
		o.saves("Office")
		g.settle(t)
		uid := o.config.Exits[0].UID
		o.shares = map[string]Share{uid: ShareAll}
		g.settle(t)
		a.shares = map[string]Share{uid: less}
		g.round(t, g.apple, a)
		o.config.Tunnels = append(o.config.Tunnels, config.Tunnel{ID: "t-Attic", Name: "Attic", Type: config.TypeWireGuard, Conf: "secret Attic", Enabled: true})
		o.config.Exits[0].Tunnels = append(o.config.Exits[0].Tunnels, "t-Attic")
		if err := o.config.Validate(); err != nil {
			t.Fatal(err)
		}
		o.saves("Attic")
		g.round(t, g.others, o)
		g.join(t, 0)
		if got := contents(t, g.apple.cloud); strings.Contains(got, "Attic") {
			t.Errorf("%s: %s", less, got)
		}
		g.settle(t)
	}
}
