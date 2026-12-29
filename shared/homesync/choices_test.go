package homesync

import (
	"errors"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/policysync"
)

func (d *device) on(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range d.cfg.Policies {
		if p.Name == name {
			return p.Enabled
		}
	}
	d.t.Fatalf("no policy %s", name)
	return false
}

func set(name string, on bool) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Policies {
			if c.Policies[i].Name == name {
				c.Policies[i].Enabled = on
			}
		}
	}
}

func TestOwnSwitches(t *testing.T) {
	h := newHome(t)
	a, b := newDevice(t, "One", "Two"), newDevice(t)
	if err := a.KeepSwitches(); !errors.Is(err, ErrNoHome) {
		t.Fatal(err)
	}
	a.join(h, "A", nil)
	a.now("One Two")
	b.join(h, "B", a)
	b.now("One Two")
	if err := b.KeepSwitches(); err != nil || !b.View().OwnSwitches {
		t.Fatal(err)
	}
	// Neither hears of the other's, also after a start.
	a.edit(set("One", false))
	b.edit(set("Two", false))
	a.edit(func(c *config.Config) { add(c, "Three") })
	b.again()
	a.now("One Three Two")
	b.now("One Three Two")
	a.now("One Three Two")
	if a.on("One") || !a.on("Two") || !b.on("One") || b.on("Two") || b.on("Three") {
		t.Fatal("a switch went over")
	}
	// Again shared: first the person sees what that does.
	left, err := b.ShareSwitches(t.Context(), nil)
	if err != nil || len(left) != 3 || !b.View().OwnSwitches || !b.on("One") {
		t.Fatal(left, err)
	}
	a.edit(set("Three", false))
	a.edit(func(c *config.Config) { add(c, "Four") })
	a.now("Four One Three Two")
	agreed := left
	if left, err = b.ShareSwitches(t.Context(), agreed); err != nil || len(left) != 3 || !b.on("One") {
		t.Fatal("something else changed meanwhile:", left, err)
	}
	b.before = func() { b.edit(func(c *config.Config) { c.Policies[0].Name += "" }) } // the settings move once
	if left, err = b.ShareSwitches(t.Context(), left); err != nil || left != nil || b.View().OwnSwitches {
		t.Fatal(left, err)
	}
	if b.on("One") || !b.on("Two") || b.on("Three") || !b.on("Four") {
		t.Fatal("not as the others have them")
	}
	b.edit(set("One", true))
	b.now("Four One Three Two")
	a.now("Four One Three Two")
	if !a.on("One") {
		t.Error("a switch does not go over again")
	}
	if left, err = b.ShareSwitches(t.Context(), nil); err != nil || left != nil {
		t.Error("said twice:", left, err)
	}
}

func TestOwnDNS(t *testing.T) {
	h := newHome(t)
	a, b := newDevice(t, "One"), newDevice(t)
	a.join(h, "A", nil)
	a.now("One")
	b.join(h, "B", a)
	b.now("One")
	dot := func(d *device) string {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.cfg.BlockDoT
	}
	block := func(s string) func(*config.Config) { return func(c *config.Config) { c.BlockDoT = s } }
	if err := b.KeepDNS(); err != nil {
		t.Fatal(err)
	}
	// Nothing differs: nothing to ask.
	if asks, err := b.ShareDNS(t.Context(), ""); err != nil || asks || b.View().OwnDNS {
		t.Fatal(asks, err)
	}
	for _, which := range []string{DNSThere, DNSHere} {
		if err := b.KeepDNS(); err != nil {
			t.Fatal(err)
		}
		a.edit(block("always"))
		b.edit(block("never"))
		a.now("One")
		b.now("One")
		a.now("One")
		if dot(a) != "always" || dot(b) != "never" {
			t.Fatal("they went over:", dot(a), dot(b))
		}
		if asks, err := b.ShareDNS(t.Context(), ""); err != nil || !asks || !b.View().OwnDNS || dot(b) != "never" {
			t.Fatal(asks, err)
		}
		if _, err := b.ShareDNS(t.Context(), "both"); err == nil {
			t.Fatal("it takes any word")
		}
		if asks, err := b.ShareDNS(t.Context(), which); err != nil || asks || b.View().OwnDNS {
			t.Fatal(asks, err)
		}
		b.now("One")
		a.now("One")
		if want := map[string]string{DNSThere: "always", DNSHere: "never"}[which]; dot(a) != want || dot(b) != want {
			t.Errorf("%s: %s and %s", which, dot(a), dot(b))
		}
	}
	// What the home device cannot be asked is no yes.
	if err := b.KeepDNS(); err != nil {
		t.Fatal(err)
	}
	b.away.Store(true)
	b.NetworkChanged()
	if _, err := b.ShareDNS(t.Context(), DNSThere); err == nil || !b.View().OwnDNS {
		t.Error("it did not ask:", err)
	}
	if _, err := b.ShareSwitches(t.Context(), []policysync.SwitchChange{}); err == nil {
		t.Error("it did not ask")
	}
}
