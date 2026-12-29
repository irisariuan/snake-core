package homesync

import (
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/policysync"
)

func tunnel(name string) config.Tunnel {
	return config.Tunnel{ID: "t-" + name, Name: name, Type: config.TypeWireGuard, Conf: "secret " + name, Enabled: true}
}

// work has the device's policy One use an exit with these tunnels.
func work(names ...string) func(*config.Config) {
	return func(c *config.Config) {
		e := config.Exit{ID: "e", Name: "Work"}
		for _, n := range names {
			c.Tunnels, e.Tunnels = append(c.Tunnels, tunnel(n)), append(e.Tunnels, "t-"+n)
		}
		c.Exits, c.Policies[0].Exit = []config.Exit{e}, "e"
		if err := c.Validate(); err != nil {
			panic(err)
		}
	}
}

func without(name string) func(*config.Config) {
	return func(c *config.Config) {
		id := ""
		c.Tunnels = slices.DeleteFunc(c.Tunnels, func(t config.Tunnel) bool {
			if t.Name == name {
				id = t.ID
			}
			return t.Name == name
		})
		for i := range c.Exits {
			c.Exits[i].Tunnels = slices.DeleteFunc(c.Exits[i].Tunnels, func(x string) bool { return x == id })
		}
	}
}

// way is what the exit Work has: its tunnels, and what it lacks.
func (d *device) way() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, e := range d.cfg.Exits {
		for _, id := range e.Tunnels {
			i := slices.IndexFunc(d.cfg.Tunnels, func(t config.Tunnel) bool { return t.ID == id })
			out = append(out, d.cfg.Tunnels[i].Name)
		}
		for _, m := range e.Missing {
			out = append(out, "no "+m.Name)
		}
	}
	return strings.Join(out, ", ")
}

func (d *device) goes(way string) {
	d.t.Helper()
	d.now("One")
	if got := d.way(); got != way {
		d.t.Fatalf("the exit has %q, want %q", got, way)
	}
}

func (d *device) id(name string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, t := range d.cfg.Tunnels {
		if t.Name == name {
			return t.ID
		}
	}
	return ""
}

func (d *device) lacks(name string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, m := range d.cfg.Exits[0].Missing {
		if m.Name == name {
			return m.ID
		}
	}
	return ""
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const (
	ofAnother = "no a tunnel of another device"
	noChoice  = "no "
)

// loses has the next round lose the answer to what it sends.
func (d *device) loses() {
	d.t.Helper()
	d.cut.Store(true)
	if err := d.Now(d.t.Context()); err == nil || d.cut.Load() {
		d.t.Fatal("nothing got lost: ", err)
	}
}

// long makes the document one that cutConn knows.
func long(c *config.Config) {
	for i := range 400 {
		c.Policies[0].Domains = append(c.Policies[0].Domains, sumOf([]byte{byte(i), byte(i >> 8)})[:60]+".example")
	}
}

// pairs are two devices, the first with a tunnel in its exit.
func pairs(t *testing.T, tunnels ...string) (a, b *device) {
	h := newHome(t)
	a, b = newDevice(t, "One"), newDevice(t)
	a.edit(work(tunnels...))
	a.edit(long)
	a.join(h, "A", nil)
	a.now("One")
	b.join(h, "B", a)
	return a, b
}

func TestShareTunnels(t *testing.T) {
	a, b := pairs(t, "Office", "Attic")
	b.goes(ofAnother)
	if v := a.View().Tunnels; v.On || len(v.Saved) > 0 {
		t.Fatal("no key goes anywhere before the person says so:", v)
	}
	ok(t, a.SaveTunnels([]string{"t-Office"}, true))
	if v := a.View().Tunnels; !v.On || !slices.Equal(v.Saved, []string{"t-Office"}) {
		t.Fatal("not at once:", v)
	}
	a.loses()
	a.again()
	a.goes("Office, Attic")
	if v := a.View().Tunnels; !v.On || !slices.Equal(v.Saved, []string{"t-Office"}) || v.Problem != "" {
		t.Fatal(v)
	}
	b.goes("no Office")
	ok(t, b.ShareTunnels(true, false))
	b.goes("Office")
	if v := b.View().Tunnels; !v.On || len(v.Saved) != 1 {
		t.Fatal(v)
	}
	// Off here: it keeps what it has, and goes on from there later.
	ok(t, b.ShareTunnels(false, false))
	b.goes("Office")
	b.goes("Office")
	if v := b.View().Tunnels; v.On || len(v.Saved) != 1 {
		t.Fatal(v)
	}
	b.edit(func(c *config.Config) { c.Tunnels[0].Conf = "new" })
	b.goes("Office")
	ok(t, b.ShareTunnels(true, false))
	b.goes("Office")
	a.goes("Office, Attic")
	if a.cfg.Tunnels[0].Conf != "new" {
		t.Fatal("the change made meanwhile is lost")
	}
	// Taken out: both keep it, each for itself.
	ok(t, b.SaveTunnels([]string{b.id("Office")}, false))
	b.goes("Office")
	a.goes("Office, Attic")
	if v := a.View().Tunnels; !v.On || len(v.Saved) != 0 {
		t.Fatal(v)
	}
	ok(t, a.SaveTunnels(nil, true))
	ok(t, b.ShareTunnels(false, false))
	ok(t, b.SaveTunnels([]string{b.id("Office")}, false))
	if b.View().Tunnels.On {
		t.Fatal("taking one out switched it on")
	}
}

// What one device takes out ends it on the others.
func TestRemoveTunnels(t *testing.T) {
	a, b := pairs(t, "Office")
	ok(t, a.SaveTunnels([]string{"t-Office"}, true))
	a.goes("Office")
	ok(t, b.ShareTunnels(true, false))
	b.goes("Office")
	ok(t, a.ShareTunnels(false, true))
	if v := a.View().Tunnels; v.On || len(v.Saved) > 0 {
		t.Fatal(v)
	}
	a.loses()
	a.goes("Office")
	b.goes("Office")
	v := b.View()
	if v.Tunnels.On || len(v.Tunnels.Saved) > 0 || !slices.ContainsFunc(v.Notes, func(n Note) bool { return n.Kind == policysync.TunnelsRemoved }) {
		t.Fatal(v.Tunnels, v.Notes)
	}
	// Once more, in one go with a new beginning.
	ok(t, b.SaveTunnels([]string{b.id("Office")}, true))
	b.goes("Office")
	ok(t, a.ShareTunnels(true, false))
	a.goes("Office")
	ok(t, a.ShareTunnels(false, true))
	ok(t, a.SaveTunnels([]string{"t-Office"}, true))
	a.goes("Office")
	a.goes("Office")
	if v := a.View().Tunnels; !v.On || len(v.Saved) != 1 {
		t.Fatal(v)
	}
}

// there says whether the home device has tunnels.
func (d *device) there() bool {
	d.t.Helper()
	client, err := d.Client()
	ok(d.t, err)
	a, err := client.Get(d.t.Context(), "", 0)
	ok(d.t, err)
	doc, _, err := d.kept.Keys.OpenDoc(a.Doc)
	ok(d.t, err)
	return doc.HasTunnels()
}

// Chosen after an answer got lost, or while it is off here already, it is done all
// the same.
func TestRemoveTunnelsLater(t *testing.T) {
	a, b := pairs(t, "Office")
	ok(t, a.SaveTunnels([]string{"t-Office"}, true))
	a.loses()
	ok(t, a.ShareTunnels(false, true))
	a.goes("Office")
	if a.there() {
		t.Fatal("the tunnel is still there")
	}
	b.goes(ofAnother)
	ok(t, a.SaveTunnels([]string{"t-Office"}, true))
	a.goes("Office")
	ok(t, a.ShareTunnels(false, false))
	a.goes("Office")
	if !a.there() {
		t.Fatal("off here took it from the others")
	}
	ok(t, a.ShareTunnels(false, true))
	a.goes("Office")
	if a.there() {
		t.Fatal("the tunnel is still there")
	}
}

// What another device saves since is not taken out with it, also not when the
// next answer gets lost as well.
func TestRemoveTunnelsOnce(t *testing.T) {
	t.Run("one lost", func(t *testing.T) { removeOnce(t, false, false) })
	t.Run("lost before", func(t *testing.T) { removeOnce(t, true, false) })
	t.Run("lost after", func(t *testing.T) { removeOnce(t, false, true) })
}

// removeOnce: before and after say when a second answer gets lost, seen from the
// other device's choice.
func removeOnce(t *testing.T, before, after bool) {
	a, b := pairs(t, "Office")
	ok(t, a.SaveTunnels([]string{"t-Office"}, true))
	a.goes("Office")
	ok(t, b.ShareTunnels(true, false))
	b.goes("Office")
	ok(t, a.ShareTunnels(false, true))
	a.loses()
	again := func() {
		a.edit(func(c *config.Config) { c.Policies[0].Domains = append(c.Policies[0].Domains, "more.example") })
		a.loses()
	}
	if before {
		again()
	}
	b.goes("Office")
	b.edit(func(c *config.Config) { c.Tunnels = append(c.Tunnels, tunnel("New")) })
	ok(t, b.SaveTunnels([]string{"t-New"}, true))
	b.goes("Office")
	if after {
		again()
	}
	a.goes("Office")
	b.goes("Office")
	if v := b.View().Tunnels; !a.there() || !v.On || len(v.Saved) != 1 || a.View().Tunnels.On {
		t.Fatal(v)
	}
}

func TestSetShare(t *testing.T) {
	a, b := pairs(t, "Office", "Attic")
	uid := func() string { return a.cfg.Exits[0].UID }
	if err := a.SetShare(uid(), "some", nil); err == nil {
		t.Fatal("took a word that means nothing")
	}
	ok(t, a.SetShare(uid(), policysync.ShareAll, []string{"t-Attic"}))
	if v := a.View().Tunnels; v.Shares[uid()] != policysync.ShareAll || !v.On {
		t.Fatal(v)
	}
	a.goes("Office, Attic")
	b.goes("no Office, no Attic")
	if v := b.View().Tunnels; v.Shares[uid()] != policysync.ShareAll || v.On {
		t.Fatal(v)
	}
	ok(t, b.ShareTunnels(true, false))
	b.goes("Attic, no Office")
	ok(t, b.SetShare(uid(), policysync.ShareNone, nil))
	b.goes("Attic")
	a.goes("Office, Attic")
	if v := a.View().Tunnels; v.Shares[uid()] != policysync.ShareNone {
		t.Fatal(v)
	}
	ok(t, a.SetShare(uid(), policysync.ShareSaved, nil))
	a.goes("Office, Attic")
	if v := a.View().Tunnels; len(v.Shares) != 0 {
		t.Fatal(v)
	}
}

// A tunnel of this device takes the place of one that it lacks, here alone.
func TestUseFor(t *testing.T) {
	a, b := pairs(t, "Office", "Attic", "Cellar")
	b.edit(func(c *config.Config) { c.Tunnels = append(c.Tunnels, tunnel("Mine")) })
	ok(t, a.SetShare(a.cfg.Exits[0].UID, policysync.ShareAll, []string{"t-Office", "t-Cellar"}))
	a.goes("Office, Attic, Cellar")
	ok(t, b.ShareTunnels(true, false))
	b.goes("Office, Cellar, no Attic")
	if b.UseFor("t-None", b.lacks("Attic")) == nil || b.UseFor("t-Mine", "none") == nil {
		t.Fatal("took what is not there")
	}
	b.away.Store(true)
	ok(t, b.UseFor("t-Mine", b.lacks("Attic")))
	if got := b.way(); got != "Office, Mine, Cellar" {
		t.Fatal("not at once and in order:", got)
	}
	b.away.Store(false)
	b.goes("Office, Mine, Cellar")
	a.goes("Office, Attic, Cellar")
	b.goes("Office, Mine, Cellar")
	if v := a.View().Tunnels; len(v.Saved) != 2 {
		t.Fatal(v)
	}
}

// Who deletes a tunnel deletes it on this device only.
func TestDeletedTunnel(t *testing.T) {
	a, b := pairs(t, "Office", "Attic")
	ok(t, a.SetShare(a.cfg.Exits[0].UID, policysync.ShareAll, []string{"t-Office", "t-Attic"}))
	a.goes("Office, Attic")
	ok(t, b.ShareTunnels(true, false))
	b.goes("Office, Attic")
	b.edit(without("Attic"))
	b.goes("Office, no Attic")
	a.goes("Office, Attic")
	b.goes("Office, no Attic")
	// And one that only this device has.
	a.edit(func(c *config.Config) {
		c.Tunnels = append(c.Tunnels, tunnel("Mine"))
		c.Exits[0].Tunnels = append(c.Exits[0].Tunnels, "t-Mine")
	})
	a.goes("Office, Attic, Mine")
	a.edit(without("Mine"))
	a.goes("Office, Attic, no Mine")
}

func TestDeletedOwn(t *testing.T) {
	a, b := pairs(t, "Office")
	b.edit(func(c *config.Config) { c.Tunnels = append(c.Tunnels, tunnel("Mine")) })
	b.goes(ofAnother)
	b.edit(func(c *config.Config) { c.Exits[0].Tunnels, c.Exits[0].Missing = []string{"t-Mine"}, nil })
	b.goes("Mine")
	a.goes("Office")
	b.edit(without("Mine"))
	b.goes(noChoice) // which blocks
	a.goes("Office")
	b.goes(noChoice)
}

// The home device puts an older copy back: the exit is as it was then, but no
// tunnel is lost, and the devices go on sharing them.
func TestTunnelsOldCopy(t *testing.T) {
	h := newHome(t)
	a, b := newDevice(t, "One"), newDevice(t)
	a.edit(work("Office", "Attic"))
	a.join(h, "A", nil)
	ok(t, a.SaveTunnels([]string{"t-Office"}, true))
	a.now("One")
	b.join(h, "B", a)
	ok(t, b.ShareTunnels(true, false))
	b.goes("Office")
	old, _ := h.store.Info()
	ok(t, a.SaveTunnels([]string{"t-Attic"}, true))
	a.goes("Office, Attic")
	b.goes("Office, Attic")
	_, err := h.store.Restore(old.Tag, "")
	ok(t, err)
	a.goes("Office")
	b.goes("Office")
	a.goes("Office")
	if a.id("Attic") == "" || b.id("Attic") == "" {
		t.Fatal("a tunnel is lost")
	}
	if x, y := a.View().Tunnels, b.View().Tunnels; !x.On || !y.On || len(x.Saved) != 2 || len(y.Saved) != 2 {
		t.Fatal(x, y)
	}
}

// The link opens the tunnels at the home device to keep them apart: iCloud does
// not even get their names.
func TestLinkWithTunnels(t *testing.T) {
	h := newHome(t)
	a, l, mac := newDevice(t, "One"), newLink(t), newApple(t, "Zero")
	a.edit(work("Office"))
	a.join(h, "A", nil)
	ok(t, a.SaveTunnels([]string{"t-Office"}, true))
	a.goes("Office")
	ok(t, l.Connect(h.pair("Mac")))
	ok(t, l.TakeLink(t.Context(), ""))
	key, err := a.Key()
	ok(t, err)
	ok(t, l.TakeKey(key))
	mac.join(l, "")
	if len(mac.doc) == 0 || strings.Contains(string(mac.doc), "Office") || !strings.Contains(string(mac.doc), "Work") {
		t.Fatal(string(mac.doc))
	}
	mac.sync()
	for i := range mac.cfg.Policies {
		if mac.cfg.Policies[i].Name == "One" {
			mac.cfg.Policies[i].Name = "Two"
		}
	}
	mac.sync()
	mac.join(l, "")
	a.now("Two Zero")
	if v := a.View().Tunnels; a.way() != "Office" || !v.On || len(v.Saved) != 1 || v.Problem != "" {
		t.Fatal(a.way(), v)
	}
}
