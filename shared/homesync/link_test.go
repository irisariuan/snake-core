package homesync

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/policysync"
	"github.com/irisariuan/snake-core/shared/synchome"
)

// apple is what the devices of Apple share in iCloud, by one of them.
type apple struct {
	t     *testing.T
	cfg   *config.Config
	state policysync.State
	doc   []byte
}

func newApple(t *testing.T, policies ...string) *apple {
	p := &apple{t: t, cfg: &config.Config{UseExits: true, Mode: config.ModeIsolated}}
	for _, n := range policies {
		add(p.cfg, n)
	}
	p.sync()
	return p
}

// sync is a round of the device through iCloud.
func (p *apple) sync() {
	p.t.Helper()
	if err := p.cfg.Validate(); err != nil {
		p.t.Fatal(err)
	}
	in := policysync.Round{Config: p.cfg, State: p.state, NewID: newID}
	var err error
	if p.doc != nil {
		if in.Cloud, err = policysync.Read(p.doc); err != nil {
			p.t.Fatal(err)
		}
	}
	r, err := in.Do()
	if err == nil && r.Uploads {
		p.doc, err = r.Doc.Data()
	}
	if err != nil {
		p.t.Fatal(err)
	}
	p.cfg, p.state = r.Config, r.Done
}

func (p *apple) has() string { return (&device{t: p.t, cfg: p.cfg}).has() }

// newLink is a Mac that has the link.
func newLink(t *testing.T) *device {
	d := newDevice(t)
	d.o.Link, d.o.Read, d.o.Save = true, nil, nil
	d.again()
	return d
}

// join is what the app does. lost: iCloud does not get it, or not the word of it.
func (p *apple) join(l *device, lost string) *Joined {
	p.t.Helper()
	j, err := l.Join(p.t.Context(), p.doc, nil, false)
	if err != nil {
		p.t.Fatal(err)
	}
	if j.Doc != nil && lost != "document" {
		p.doc = j.Doc
		if lost != "word" {
			if err := l.Arrived(j.Version); err != nil {
				p.t.Fatal(err)
			}
		}
	}
	return j
}

func TestLink(t *testing.T) {
	h := newHome(t)
	mac, l, pc := newApple(t, "One", "Two"), newLink(t), newDevice(t, "Three")
	if _, err := l.Join(t.Context(), mac.doc, nil, false); !errors.Is(err, ErrNoHome) {
		t.Fatal(err)
	}
	if err := l.Connect(h.pair("Mac")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Join(t.Context(), mac.doc, nil, false); !errors.Is(err, errNoLink) || l.View().Needs != NeedsLink {
		t.Fatal(err, l.View())
	}
	if err := l.TakeLink(t.Context(), ""); err != nil || !l.View().Waiting || l.View().Problem != "" {
		t.Fatal(err, l.View())
	}
	if j := mac.join(l, ""); j.Doc != nil || l.View().Waiting || !l.View().HasKey {
		t.Fatalf("%s %+v", j.Doc, l.View())
	}
	pc.join(h, "PC", l)
	pc.now("One Three Two")
	l.Now(t.Context())
	if !l.View().Waiting {
		t.Fatalf("%+v", l.View())
	}
	mac.join(l, "")
	mac.sync()
	if got := mac.has(); got != "One Three Two" {
		t.Fatal(got)
	}
	for range 300 { // long enough for cutConn
		mac.cfg.Policies[1].Domains = append(mac.cfg.Policies[1].Domains, newID()+".example")
	}
	// Whatever gets lost, what was deleted stays away and nothing is twice.
	for i, lost := range []string{"document", "word", ""} {
		mac.cfg.Policies[0].Domains = []string{strings.Repeat("x", i+1) + ".example"}
		mac.sync()
		pc.edit(func(c *config.Config) { add(c, "New"+lost) })
		pc.edit(remove([]string{"Three", "Newdocument", "Newword"}[i]))
		pc.Now(t.Context())
		if i == 1 {
			l.cut.Store(true) // the home device has it, but the link does not hear so
			if _, err := l.Join(t.Context(), mac.doc, nil, false); err == nil || l.cut.Load() {
				t.Error("nothing was cut")
			}
			l.again()
		}
		mac.join(l, lost)
		mac.cfg.Policies[0].Domains = []string{strings.Repeat("y", i+1) + ".example"}
		mac.sync()
		l.again()
		mac.join(l, "")
		mac.sync()
		pc.Now(t.Context())
		want := []string{"Newdocument One Two", "Newword One Two", "New One Two"}[i]
		if a, b := mac.has(), pc.has(); a != want || b != want {
			t.Fatalf("lost %q: %s, %s", lost, a, b)
		}
	}
	if v := l.View(); len(v.Notes) > 0 || v.Problem != "" {
		t.Errorf("%+v", v)
	}
}

// Only one device is the link, and another one takes its place by its name.
func TestLinkTaken(t *testing.T) {
	h := newHome(t)
	mac, l, other := newApple(t, "One"), newLink(t), newLink(t)
	l.Connect(h.pair("Mac"))
	if err := l.TakeLink(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	mac.join(l, "")
	other.Connect(h.pair("Mini"))
	if err := other.TakeLink(t.Context(), ""); !errors.Is(err, synchome.ErrLinked) || other.View().LinkName != "Mac" || other.View().Needs != NeedsLink {
		t.Fatal(err, other.View())
	}
	if err := other.TakeLink(t.Context(), "Mac"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Join(t.Context(), mac.doc, nil, false); !errors.Is(err, synchome.ErrLinked) || l.View().LinkName != "Mini" || l.View().Waiting {
		t.Fatal(err, l.View())
	}
	// It lacks the key: it takes it over, or begins anew.
	if _, err := other.Join(t.Context(), mac.doc, nil, false); !errors.Is(err, policysync.ErrNoKey) || other.View().Needs != NeedsKey || other.View().Waiting {
		t.Fatal(err, other.View())
	}
	if err := other.Now(t.Context()); !errors.Is(err, policysync.ErrNoKey) {
		t.Error("forgotten:", err)
	}
	if _, err := other.Join(t.Context(), mac.doc, nil, true); err != nil || !other.View().HasKey {
		t.Fatal(err)
	}
	other.DropLink(t.Context())
	if link, _ := h.store.Link(); link != "" {
		t.Error("still the link")
	}
}

// A copy that was put back, or a home device that was emptied, deletes nothing.
func TestLinkCopyPutBack(t *testing.T) {
	h := newHome(t)
	mac, l, pc := newApple(t, "One"), newLink(t), newDevice(t)
	l.Connect(h.pair("Mac"))
	l.TakeLink(t.Context(), "")
	mac.join(l, "")
	old, _ := h.store.Info()
	pc.join(h, "PC", l)
	pc.now("One")
	add(mac.cfg, "Two")
	mac.sync()
	mac.join(l, "")
	pc.now("One Two")
	if _, err := h.store.Restore(old.Tag, "x"); err != nil {
		t.Fatal(err)
	}
	// Devices write on from there, so the count tells nothing.
	for _, n := range []string{"A", "B", "C"} {
		pc.edit(func(c *config.Config) { add(c, n) })
		pc.Now(t.Context())
	}
	mac.join(l, "")
	mac.sync()
	if got := mac.has(); got != "A B C One Two" {
		t.Error(got)
	}
	if err := h.store.Clear(); err != nil {
		t.Fatal(err)
	}
	// With all that, it forgot who the link is.
	if err := l.TakeLink(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	mac.join(l, "")
	pc.now("A B C One Two")
}

// It hears by itself of a change at the home device, and writes what the app
// says nowhere in the open.
func TestLinkWaits(t *testing.T) {
	h := newHome(t)
	mac, l, pc := newApple(t, "Private"), newLink(t), newDevice(t)
	l.o.Watch = true
	l.again()
	l.Start()
	l.Connect(h.pair("Mac"))
	l.TakeLink(t.Context(), "")
	mac.join(l, "")
	pc.join(h, "PC", l)
	pc.now("Private")
	if l.View().Waiting {
		t.Error("nothing changed")
	}
	pc.edit(func(c *config.Config) { add(c, "Two") })
	pc.now("Private Two")
	eventually(t, "a change", func() bool { return l.View().Waiting })
	mac.join(l, "")
	doc, _ := h.store.Get()
	view, _ := json.Marshal(l.View())
	if strings.Contains(string(doc.Doc)+string(view), "Private") {
		t.Error("in the open")
	}
	pc.edit(func(c *config.Config) { add(c, "Three") })
	pc.now("Private Three Two")
	eventually(t, "a change", func() bool { return l.View().Waiting })
	// Damaged by the app: said once, and not asked for again and again.
	if _, err := l.Join(t.Context(), []byte("{}"), nil, false); err == nil || l.View().Waiting || l.View().Problem == "" {
		t.Errorf("%v %+v", err, l.View())
	}
	mac.join(l, "")
	if l.View().Problem != "" {
		t.Error(l.View())
	}
	// Another one takes its place, though nothing else changes.
	other := newLink(t)
	other.Connect(h.pair("Mini"))
	if err := other.TakeLink(t.Context(), "Mac"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "it is the link no more", func() bool { return l.View().Needs == NeedsLink && l.View().LinkName == "Mini" })
}

// A late word about an earlier document is none about the last one.
func TestLinkArrivedLate(t *testing.T) {
	h := newHome(t)
	mac, l, pc := newApple(t, "One"), newLink(t), newDevice(t, "Two")
	l.Connect(h.pair("Mac"))
	l.TakeLink(t.Context(), "")
	mac.join(l, "")
	pc.join(h, "PC", l)
	pc.now("One Two")
	first := mac.join(l, "document")
	pc.edit(func(c *config.Config) { add(c, "Three") })
	pc.now("One Three Two")
	mac.join(l, "document")
	mac.doc = first.Doc
	if err := l.Arrived(first.Version); err != nil {
		t.Fatal(err)
	}
	mac.join(l, "")
	mac.sync()
	pc.now("One Three Two")
	if got := mac.has(); got != "One Three Two" {
		t.Error(got)
	}
}
