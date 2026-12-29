package homesync

import (
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/policysync"
)

func (d *device) policy(name string) *config.Policy {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range d.cfg.Policies {
		if p.Name == name {
			return &p
		}
	}
	return nil
}

func (d *device) ref(name string) policysync.Ref {
	d.t.Helper()
	p := d.policy(name)
	if p == nil {
		d.t.Fatalf("no policy %s", name)
	}
	return policysync.Ref{Kind: "policy", ID: strconv.Itoa(p.ID)}
}

// keep does it, and checks that it asked for want ("": it did not).
func (d *device) keep(what policysync.Ref, here bool, answer, want string) *policysync.Ask {
	d.t.Helper()
	ask, err := d.Keep(what, here, answer)
	if err != nil {
		d.t.Fatal(err)
	}
	if got := ask; got == nil && want != "" || got != nil && got.Asks != want {
		d.t.Fatalf("it asks %+v, not %q", got, want)
	}
	return ask
}

// here is what is only on this device.
func (d *device) here() (items []policysync.KeptItem, waits []policysync.Waiting) {
	d.t.Helper()
	got, err := d.Here()
	if err != nil {
		d.t.Fatal(err)
	}
	return slices.DeleteFunc(got.Items, func(i policysync.KeptItem) bool { return !i.Here }), got.Waits
}

func site(name, site string) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Policies {
			if c.Policies[i].Name == name {
				c.Policies[i].Domains = []string{site}
			}
		}
	}
}

func (d *device) hasSite(name, site string) bool {
	p := d.policy(name)
	return p != nil && slices.Equal(p.Domains, []string{site})
}

func twoDevices(t *testing.T, policies ...string) (a, b *device, both func(string, string)) {
	h := newHome(t)
	a, b = newDevice(t, policies...), newDevice(t)
	a.join(h, "A", nil)
	if err := a.Now(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.join(h, "B", a)
	return a, b, func(forA, forB string) {
		t.Helper()
		for _, d := range []*device{a, b, a} {
			if err := d.Now(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		a.now(forA)
		b.now(forB)
	}
}

func TestKeepHere(t *testing.T) {
	a, b, both := twoDevices(t, "One", "Two")
	if _, err := newDevice(t, "One").Keep(policysync.Ref{Kind: "policy", ID: "1"}, true, ""); !errors.Is(err, ErrNoHome) {
		t.Fatal(err)
	}
	both("One Two", "One Two")
	one := b.ref("One")

	// Theirs stays there, and neither hears of the other's changes.
	b.keep(one, true, "", policysync.AskKeep)
	if b.policy("One").OnlyHere {
		t.Fatal("marked before the answer")
	}
	b.keep(one, true, policysync.KeepThere, "")
	b.edit(site("One", "b.example"))
	a.edit(site("One", "a.example"))
	both("One Two", "One Two")
	b.again()
	both("One Two", "One Two")
	if !a.hasSite("One", "a.example") || !b.hasSite("One", "b.example") {
		t.Fatal("a change went over")
	}
	if items, waits := b.here(); len(items) != 1 || items[0].Name != "One" || !items[0].There || len(waits) != 0 {
		t.Fatal(items, waits)
	}

	// Theirs again.
	if ask := b.keep(one, false, "", policysync.AskWhich); !ask.Both {
		t.Fatal(ask)
	}
	b.keep(one, false, policysync.TakeTheirs, "")
	b.keep(one, false, "", "") // on its way
	both("One Two", "One Two")
	if !b.hasSite("One", "a.example") || b.policy("One").OnlyHere {
		t.Fatal("it has not theirs")
	}

	// This one for all.
	b.keep(one, true, policysync.KeepThere, "")
	b.edit(site("One", "c.example"))
	both("One Two", "One Two")
	b.keep(one, false, policysync.ShareIt, "")
	both("One Two", "One Two")
	if !a.hasSite("One", "c.example") {
		t.Fatal("it is not shared again")
	}

	// Both.
	b.keep(one, true, policysync.KeepThere, "")
	b.edit(site("One", "d.example"))
	b.keep(one, false, policysync.ShareBoth, "")
	both("One One (other version) Two", "One One (other version) Two")
	if !b.hasSite("One", "c.example") || !a.hasSite("One (other version)", "d.example") {
		t.Fatal("not both")
	}

	// Gone there, and back.
	two := b.ref("Two")
	b.keep(two, true, policysync.RemoveThere, "")
	both("One One (other version)", "One One (other version) Two")
	b.keep(two, false, "", "")
	both("One One (other version) Two", "One One (other version) Two")

	// Deleted here before the next round: theirs comes.
	b.keep(two, true, policysync.KeepThere, "")
	b.edit(func(c *config.Config) {
		c.Policies = slices.DeleteFunc(c.Policies, func(p config.Policy) bool { return p.Name == "Two" })
	})
	both("One One (other version) Two", "One One (other version) Two")
	if b.policy("Two").OnlyHere {
		t.Error("theirs is marked")
	}
	for _, bad := range []policysync.Ref{{Kind: "policy", ID: "99"}, {Kind: "tunnel", ID: "t1"}, {}} {
		if _, err := b.Keep(bad, true, ""); err == nil {
			t.Error("taken:", bad)
		}
	}
	if _, err := b.Keep(b.ref("Two"), true, "take"); err == nil {
		t.Error("it takes an answer to another question")
	}
}

func TestKeepFolderAndExit(t *testing.T) {
	a, b, both := twoDevices(t, "One", "Two")
	a.edit(func(c *config.Config) {
		c.Folders = []config.Folder{{Name: "F"}}
		c.Policies[0].Folder = "F"
		c.Exits = append(c.Exits, config.Exit{ID: "e9", Name: "Out", Kind: config.ExitTunnels, Missing: []config.Missing{{Kind: config.MissingChoice}}})
		c.Policies[1].Exit = "e9"
	})
	both("One Two", "One Two")
	f := policysync.Ref{Kind: "folder", ID: "F"}
	b.keep(f, true, "", policysync.AskKeep)
	b.keep(f, true, policysync.KeepThere, "")
	b.edit(func(c *config.Config) {
		add(c, "Three")
		c.Policies[len(c.Policies)-1].Folder = "F"
	})
	both("One Two", "One Three Two")
	if _, err := b.Keep(b.ref("Three"), false, ""); err == nil {
		t.Error("shared out of a folder that is only here")
	}
	if ask := b.keep(f, false, "", policysync.AskInside); !slices.Equal(ask.Alone, []string{"Three"}) {
		t.Fatal(ask)
	}
	b.keep(f, false, policysync.ShareIt, "")
	both("One Two", "One Three Two")
	b.keep(b.ref("Three"), false, "", "")
	both("One Three Two", "One Three Two")

	// An exit that the others use cannot go from them.
	var out policysync.Ref
	for _, e := range b.cfg.Exits {
		if e.Name == "Out" {
			out = policysync.Ref{Kind: "exit", ID: e.ID}
		}
	}
	if ask := b.keep(out, true, "", policysync.AskKeep); !slices.Equal(ask.UsedBy, []string{"Two"}) {
		t.Fatal(ask)
	}
	b.keep(out, true, policysync.RemoveThere, policysync.AskKeep)

	// A policy that uses something of this device waits, and says why.
	b.edit(func(c *config.Config) {
		c.RuleLists = append(c.RuleLists, config.RuleList{Name: "L", Domains: []string{"l.example"}, OnlyHere: true})
		for i := range c.Policies {
			if c.Policies[i].Name == "Two" {
				c.Policies[i].Lists = []string{"L"}
			}
		}
	})
	both("One Three Two", "One Three Two")
	if len(a.policy("Two").Lists) > 0 {
		t.Fatal("a list that the others do not have")
	}
	items, waits := b.here()
	if len(items) != 1 || len(waits) != 1 || waits[0].Name != "Two" || waits[0].Why[0].Kind != policysync.WhyUses || *waits[0].Why[0].Item != (policysync.Ref{Kind: "list", ID: "L"}) {
		t.Fatalf("%+v %+v", items, waits)
	}
	b.keep(policysync.Ref{Kind: "list", ID: "L"}, false, "", "")
	both("One Three Two", "One Three Two")
	if !slices.Equal(a.policy("Two").Lists, []string{"L"}) {
		t.Error("it still waits")
	}
}

// Nothing goes from the others without a yes, and nothing to them.
func TestKeepIsSafe(t *testing.T) {
	t.Run("a removal taken back", func(t *testing.T) {
		_, b, both := twoDevices(t, "One", "Two")
		both("One Two", "One Two")
		for _, n := range []string{"One", "Two"} {
			b.keep(b.ref(n), true, policysync.RemoveThere, "")
		}
		b.keep(b.ref("One"), true, policysync.KeepThere, "")
		b.keep(b.ref("Two"), false, policysync.ShareBoth, "")
		b.edit(remove("One"))
		both("One Two Two (other version)", "One Two Two (other version)")
	})
	t.Run("a lost answer", func(t *testing.T) {
		a, b, both := twoDevices(t, "One")
		both("One", "One")
		b.cut.Store(true)
		b.edit(func(c *config.Config) {
			add(c, "New")
			for i := range 400 {
				c.Policies[1].Domains = append(c.Policies[1].Domains, sumOf([]byte{byte(i), byte(i >> 8)})[:60]+".example")
			}
		})
		if err := b.Now(t.Context()); err == nil || b.cut.Load() {
			t.Fatal("nothing got lost", err)
		}
		b.keep(b.ref("New"), true, "", policysync.AskKeep)
		b.keep(b.ref("New"), true, policysync.KeepThere, "")
		if items, _ := b.here(); len(items) != 1 || !items[0].There {
			t.Error(items)
		}
		b.edit(remove("New"))
		a.now("New One")
		both("New One", "New One")
	})
	t.Run("a question that is over", func(t *testing.T) {
		a, b, both := twoDevices(t, "One")
		a.edit(func(c *config.Config) { c.Folders, c.Policies[0].Folder = []config.Folder{{Name: "F"}}, "F" })
		both("One", "One")
		f := policysync.Ref{Kind: "folder", ID: "F"}
		b.keep(f, true, policysync.KeepThere, "")
		b.edit(func(c *config.Config) {
			add(c, "Private")
			c.Policies[1].Folder = "F"
		})
		b.edit(site("One", "x.example"))
		both("One", "One Private")
		b.keep(f, false, "", policysync.AskWhich)
		a.edit(site("One", "x.example"))
		both("One", "One Private")
		b.keep(f, false, policysync.ShareIt, "")
		both("One", "One Private")
		b.keep(f, true, policysync.KeepThere, "")
		b.keep(f, false, policysync.ShareInside, "")
		both("One Private", "One Private")
	})
	t.Run("a round in the middle", func(t *testing.T) {
		_, b, both := twoDevices(t, "One")
		both("One", "One")
		b.edit(func(c *config.Config) { c.Policies[0].OnlyHere = true })
		b.saved = func() { b.Now(t.Context()) }
		b.keep(b.ref("One"), false, policysync.ShareBoth, "")
		both("One One (other version)", "One One (other version)")
	})
}
