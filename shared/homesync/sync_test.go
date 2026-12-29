package homesync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/internal/testport"
	"github.com/irisariuan/snake-core/shared/policysync"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake-core/shared/synchome"
)

func TestMain(m *testing.M) {
	changeWait, idleWait, retryWait, watchWait = 20*time.Millisecond, 200*time.Millisecond, 20*time.Millisecond, 2*time.Second
	os.Exit(m.Run())
}

// home is a home device that is really there.
type home struct {
	t     *testing.T
	store *synchome.Store
	srv   *control.Server
	mu    sync.Mutex
	conf  *control.Config

	tunnels synchome.Tunnels
}

func newHome(t *testing.T) *home {
	h := &home{t: t, store: synchome.Open(t.TempDir()), conf: &control.Config{On: true}}
	if err := errors.Join(h.store.Create(), h.conf.Fill("home")); err != nil {
		t.Fatal(err)
	}
	h.conf.Port = testport.Free(t, 1)
	mux := http.NewServeMux()
	h.store.Routes(mux, synchome.Options{
		Caller: func(ctx context.Context) (synchome.Device, bool) {
			d, ok := control.Caller(ctx)
			return synchome.Device{Name: d.Name, Pin: d.Pin}, ok
		},
		Name: func(pin string) string {
			h.mu.Lock()
			defer h.mu.Unlock()
			for _, c := range h.conf.Controllers {
				if c.Pin == pin {
					return c.Name
				}
			}
			return ""
		},
		Tunnels: func() synchome.Tunnels {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.tunnels
		},
	})
	h.srv = control.New(control.Options{Handler: mux})
	t.Cleanup(h.srv.Close)
	h.change(func(*control.Config) {})
	return h
}

func (h *home) change(do func(*control.Config)) {
	h.t.Helper()
	h.mu.Lock()
	h.conf = h.conf.Clone()
	do(h.conf)
	c := h.conf
	h.mu.Unlock()
	if err := h.srv.Apply(c); err != nil {
		h.t.Fatal(err)
	}
}

// pair is what a new device has once it is paired.
func (h *home) pair(name string) control.Computer {
	h.t.Helper()
	own := &control.Config{}
	if err := own.Fill(name); err != nil {
		h.t.Fatal(err)
	}
	pin, _ := own.Pin()
	h.change(func(c *control.Config) {
		c.Controllers = append(c.Controllers, control.Controller{Name: name, Pin: pin})
	})
	here, _ := h.conf.Pin()
	return control.Computer{Name: "Home", Addr: fmt.Sprint("127.0.0.1:", h.conf.Port), Pin: here, Cert: own.Cert, Key: own.Key}
}

// device has settings and a Sync.
type device struct {
	*Sync
	cut     atomic.Bool // the next answer to a document gets lost
	writes  atomic.Int64
	away    atomic.Bool
	tunnels synchome.Tunnels
	t       *testing.T
	o       Options
	mu      sync.Mutex
	cfg     *config.Config
	version int
	saves   int
	refuse  error
	before  func() // runs once, before the next Save
	saved   func() // and after it
}

func newDevice(t *testing.T, policies ...string) *device {
	d := &device{t: t, cfg: &config.Config{UseExits: true, Mode: config.ModeIsolated}}
	for _, p := range policies {
		add(d.cfg, p)
	}
	d.o = Options{
		Path: Path(filepath.Join(t.TempDir(), "config.json")),
		Read: func() (*config.Config, string, error) {
			d.mu.Lock()
			defer d.mu.Unlock()
			return copied(t, d.cfg), fmt.Sprint(d.version), nil
		},
		Save: func(c *config.Config, over string) (string, error) {
			d.mu.Lock()
			do := d.before
			d.before = nil
			d.mu.Unlock()
			if do != nil {
				do()
			}
			defer func() {
				d.mu.Lock()
				do := d.saved
				d.saved = nil
				d.mu.Unlock()
				if do != nil {
					do()
				}
			}()
			d.mu.Lock()
			defer d.mu.Unlock()
			if over != fmt.Sprint(d.version) {
				return "", ErrMoved
			}
			if d.refuse != nil {
				return "", d.refuse
			}
			c = copied(t, c)
			if err := c.Validate(); err != nil {
				return "", err
			}
			d.cfg, d.saves = c, d.saves+1
			d.version++
			return fmt.Sprint(d.version), nil
		},
		Away: func(_ context.Context, _ control.Computer, t synchome.Tunnels) (net.Conn, error) {
			d.mu.Lock()
			d.tunnels = t
			d.mu.Unlock()
			return nil, errors.New("no tunnel")
		},
		Dial: func(ctx context.Context, home control.Computer) (net.Conn, error) {
			if d.away.Load() {
				return nil, errors.New("not at home")
			}
			var n net.Dialer
			c, err := n.DialContext(ctx, "tcp", home.Addr)
			return &cutConn{Conn: c, d: d}, err
		},
		Logf: t.Logf,
	}
	d.again()
	return d
}

// cutConn loses the answer to what is large enough to be a document.
type cutConn struct {
	net.Conn
	d    *device
	sent atomic.Int64
}

func (c *cutConn) Write(b []byte) (int, error) {
	c.sent.Add(int64(len(b)))
	c.d.writes.Add(1)
	return c.Conn.Write(b)
}

func (c *cutConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil && c.sent.Swap(0) > 5000 && c.d.cut.Load() {
		c.d.cut.Store(false)
		c.Conn.Close()
		return 0, net.ErrClosed
	}
	return n, err
}

// again starts the program anew.
func (d *device) again() {
	if d.Sync != nil {
		d.Close()
	}
	d.Sync = New(d.o)
	d.t.Cleanup(d.Close)
}

func copied(t *testing.T, c *config.Config) *config.Config {
	b, err := json.Marshal(c)
	out := &config.Config{}
	if err == nil {
		err = json.Unmarshal(b, out)
	}
	if err != nil {
		t.Error(err)
	}
	return out
}

func add(c *config.Config, name string) {
	id := 1
	for _, p := range c.Policies {
		id = max(id, p.ID+1)
	}
	c.Policies = append(c.Policies, config.Policy{ID: id, Name: name, Enabled: true, Exit: "block", Domains: []string{strings.ToLower(name) + ".example"}})
}

func (d *device) edit(do func(*config.Config)) {
	d.mu.Lock()
	d.cfg = copied(d.t, d.cfg)
	do(d.cfg)
	d.version++
	d.mu.Unlock()
}

func remove(name string) func(*config.Config) {
	return func(c *config.Config) {
		c.Policies = slices.DeleteFunc(c.Policies, func(p config.Policy) bool { return p.Name == name })
	}
}

func (d *device) has() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var names []string
	for _, p := range d.cfg.Policies {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	return strings.Join(names, " ")
}

func (d *device) now(want string) {
	d.t.Helper()
	if err := d.Now(d.t.Context()); err != nil {
		d.t.Fatal(err)
	}
	if got := d.has(); got != want {
		d.t.Fatalf("has %q, want %q", got, want)
	}
}

func (d *device) join(h *home, name string, from *device) {
	d.t.Helper()
	if err := d.Connect(h.pair(name)); err != nil {
		d.t.Fatal(err)
	}
	if from == nil {
		return
	}
	if err := d.Now(d.t.Context()); !errors.Is(err, policysync.ErrNoKey) || d.View().Needs != NeedsKey {
		d.t.Fatalf("without the key: %v, needs %q", err, d.View().Needs)
	}
	if _, err := d.Key(); !errors.Is(err, policysync.ErrNoKey) {
		d.t.Error("it hands over a key:", err)
	}
	key, err := from.Key()
	if err == nil {
		err = d.TakeKey(key)
	}
	if err != nil {
		d.t.Fatal(err)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not yet: " + what)
		}
	}
}

func TestTwoDevices(t *testing.T) {
	h := newHome(t)
	a, b := newDevice(t, "One", "Two"), newDevice(t, "Three")
	if err := a.Now(t.Context()); !errors.Is(err, ErrNoHome) {
		t.Fatal(err)
	}
	a.join(h, "A", nil)
	a.now("One Two")
	b.join(h, "B", a)
	b.now("One Three Two")
	a.now("One Three Two")
	if err := a.Connect(newHome(t).pair("A")); !errors.Is(err, ErrHasHome) {
		t.Error(err)
	}
	// Both ways, and also what was deleted.
	b.edit(remove("One"))
	a.edit(func(c *config.Config) { add(c, "Four") })
	b.now("Three Two")
	a.now("Four Three Two")
	b.now("Four Three Two")
	// Nothing to do: nothing is written.
	i, _ := h.store.Info()
	saves := a.saves
	a.now("Four Three Two")
	if j, _ := h.store.Info(); j.Tag != i.Tag || a.saves != saves {
		t.Error("written without a change")
	}
	// After a new start it goes on from there.
	b.edit(remove("Two"))
	b.again()
	b.now("Four Three")
	a.again()
	a.now("Four Three")
	v := a.View()
	if !v.On || v.Home != "Home" || !v.HasKey || v.Last.IsZero() || v.Problem != "" || v.Notes == nil {
		t.Errorf("%+v", v)
	}
	// What lies there and in the log tells nothing.
	doc, err := h.store.Get()
	if err != nil || strings.Contains(string(doc.Doc), "Four") {
		t.Error(string(doc.Doc), err)
	}
}

// A copy that was put back is no word that the rest was deleted.
func TestCopyPutBack(t *testing.T) {
	h := newHome(t)
	a, b := newDevice(t, "One"), newDevice(t)
	a.join(h, "A", nil)
	a.now("One")
	old, _ := h.store.Info()
	b.join(h, "B", a)
	b.now("One")
	a.edit(func(c *config.Config) { add(c, "Two") })
	a.now("One Two")
	b.now("One Two")
	v, err := h.store.Get()
	if err != nil {
		t.Fatal(err)
	}
	copies, err := h.store.Copies()
	if err != nil || len(copies) == 0 {
		t.Fatal(copies, err)
	}
	if _, err := h.store.Restore(old.Tag, "x"); err != nil {
		t.Fatal(err)
	}
	b.now("One Two")
	a.now("One Two")
	// Emptied: the first device fills it again.
	if err := h.store.Clear(); err != nil {
		t.Fatal(err)
	}
	a.now("One Two")
	b.now("One Two")
	if now, _ := h.store.Get(); now.Line == v.Line {
		t.Error("the same line")
	}
}

func TestSettingsMove(t *testing.T) {
	h := newHome(t)
	a, b := newDevice(t, "One"), newDevice(t)
	a.join(h, "A", nil)
	a.now("One")
	b.join(h, "B", a)
	// The person saves something just before the round does.
	b.before = func() { b.edit(func(c *config.Config) { add(c, "Two") }) }
	b.now("One Two")
	a.now("One Two")
	// Refused: not again until something changes, and nothing goes up.
	b.refuse = errors.New("policy Secret is wrong")
	a.edit(func(c *config.Config) { add(c, "Three") })
	a.now("One Three Two")
	i, _ := h.store.Info()
	saves := b.saves
	if err := b.Now(t.Context()); err == nil || !strings.Contains(b.View().Problem, "Secret") || logged(err) != errRefused {
		t.Error(err)
	}
	b.refuse = nil
	if err := b.round(t.Context()); err == nil {
		t.Error("tried again at once")
	}
	if b.saves != saves {
		t.Error("saved")
	}
	if j, _ := h.store.Info(); i.Tag != j.Tag {
		t.Error("written")
	}
	b.now("One Three Two")
	// Switched off, and disconnected, while the round is under way.
	a.edit(func(c *config.Config) { add(c, "Four") })
	a.now("Four One Three Two")
	b.before = func() { b.Set(false) }
	if err := b.Now(t.Context()); !errors.Is(err, errOff) || b.View().On {
		t.Error(err)
	}
	b.Set(true)
	b.now("Four One Three Two")
	a.edit(remove("Four"))
	a.now("One Three Two")
	b.before = func() { b.Disconnect() }
	if err := b.Now(t.Context()); !errors.Is(err, ErrNoHome) {
		t.Error(err)
	}
	if data, _ := os.ReadFile(b.o.Path); strings.Contains(string(data), "PRIVATE") || strings.Contains(string(data), "secret") || strings.Contains(string(data), "One") {
		t.Errorf("left after the end: %s", data)
	}
}

func TestLocked(t *testing.T) {
	h := newHome(t)
	a, b := newDevice(t, "One"), newDevice(t, "Two")
	a.join(h, "A", nil)
	a.now("One")
	b.join(h, "B", nil)
	if err := b.Now(t.Context()); !errors.Is(err, policysync.ErrNoKey) {
		t.Fatal(err)
	}
	// The key is lost: b begins anew, and a needs its key then.
	if err := b.Anew(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := a.Now(t.Context()); !errors.Is(err, policysync.ErrNoKey) || a.View().HasKey {
		t.Fatal(err)
	}
	key, err := b.Key()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.TakeKey(key); err != nil {
		t.Fatal(err)
	}
	a.now("One Two")
	b.now("One Two")
	// A copy from before, with the key of then.
	copies, err := h.store.Copies()
	if err != nil {
		t.Fatal(err)
	}
	was := false
	for _, c := range copies {
		if c.By == "A" {
			was = true
			if _, err := h.store.Restore(c.Tag, "x"); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if !was {
		t.Fatalf("no copy of A: %+v", copies)
	}
	a.now("One Two")
	a.again()
	if old, err := a.Key(); err != nil || old.ID == key.ID {
		t.Error("hands over the key that is not in use:", old, err)
	}

	// What is there is not of these devices.
	key, _ = a.Key()
	i, _ := h.store.Info()
	bad := strings.ReplaceAll(`{"format":9,"sealed":{"key":"K","data":"AAAA"}}`, "K", key.ID)
	if _, err := h.store.Put(i.Tag, json.RawMessage(bad), synchome.Device{Name: "x", Pin: "x"}, synchome.AsDevice); err != nil {
		t.Fatal(err)
	}
	if err := a.Now(t.Context()); err == nil || a.View().Needs != NeedsNew {
		t.Error(err, a.View().Needs)
	}
	i, _ = h.store.Info()
	if _, err := h.store.Put(i.Tag, json.RawMessage(strings.Replace(bad, "9", "10", 1)), synchome.Device{Name: "x", Pin: "x"}, synchome.AsDevice); err != nil {
		t.Fatal(err)
	}
	if err := a.Anew(t.Context()); !errors.Is(err, policysync.ErrNewer) || a.View().Needs != NeedsUpdate {
		t.Error(err, a.View().Needs)
	}
	h.change(func(c *control.Config) { c.Controllers = c.Controllers[1:] })
	if err := a.Now(t.Context()); !errors.Is(err, synchome.ErrNotHere) || a.View().Needs != NeedsPairing {
		t.Error(err, a.View().Needs)
	}
	// Paired again it still has its key.
	if err := a.Connect(h.pair("A")); err != nil || !a.View().HasKey {
		t.Error(err, a.View())
	}
	if err := a.Now(t.Context()); a.View().Needs == NeedsPairing {
		t.Error(err)
	}
}

// The home device has another address.
func TestMoved(t *testing.T) {
	h := newHome(t)
	a := newDevice(t, "One")
	if err := a.SetAddr("127.0.0.1"); !errors.Is(err, ErrNoHome) {
		t.Error(err)
	}
	a.join(h, "A", nil)
	a.now("One")
	was := a.View().Addr
	if err := a.SetAddr("127.0.0.2:1"); err != nil || a.View().Addr != "127.0.0.2:1" {
		t.Error(err, a.View().Addr)
	}
	if err := a.Now(t.Context()); err == nil {
		t.Error("it is still at the old address")
	}
	if err := a.SetAddr("no address/"); err == nil {
		t.Error(a.View().Addr)
	}
	if err := a.SetAddr(was); err != nil {
		t.Error(err)
	}
	a.now("One")
}

// By themselves the devices hear of each other's changes.
func TestByItself(t *testing.T) {
	for _, watch := range []bool{true, false} {
		h := newHome(t)
		a, b := newDevice(t, "One"), newDevice(t)
		a.o.Watch, b.o.Watch = watch, watch
		a.again()
		b.again()
		a.Start()
		b.Start()
		a.join(h, "A", nil)
		eventually(t, "the first round", func() bool { return a.View().HasKey && !a.View().Last.IsZero() })
		b.join(h, "B", a)
		eventually(t, "B has One", func() bool { return b.has() == "One" })
		b.edit(func(c *config.Config) { add(c, "Two") })
		b.Changed()
		eventually(t, "A has Two", func() bool { return a.has() == "One Two" })
		h.change(func(c *control.Config) { c.On = false })
		eventually(t, "a problem", func() bool { a.Changed(); return a.View().Problem != "" })
		b.edit(func(c *config.Config) { add(c, "Three") })
		h.change(func(c *control.Config) { c.On = true })
		b.NetworkChanged()
		eventually(t, "A has Three", func() bool { return a.has() == "One Three Two" && a.View().Problem == "" })
		// With nothing to do it is quiet.
		a.Set(false)
		a.edit(func(c *config.Config) { add(c, "Four") })
		a.Changed()
		time.Sleep(300 * time.Millisecond)
		if b.has() != "One Three Two" {
			t.Error("synced while off")
		}
		a.Set(true)
		eventually(t, "B has Four", func() bool { return b.has() == "Four One Three Two" })
	}
}

func TestDamagedFile(t *testing.T) {
	h := newHome(t)
	a := newDevice(t, "One")
	a.join(h, "A", nil)
	a.now("One")
	os.WriteFile(a.o.Path, []byte("{"), 0o600)
	a.again()
	if a.View().FileError == "" || a.Now(t.Context()) == nil || a.Connect(h.pair("B")) == nil {
		t.Error("it goes on without its file")
	}
	if data, _ := os.ReadFile(a.o.Path); string(data) != "{" {
		t.Error("overwritten")
	}
	if err := a.Disconnect(); err != nil || a.View().FileError != "" {
		t.Error(err)
	}
	if err := a.Connect(h.pair("C")); err != nil {
		t.Error(err)
	}
	if i, err := os.Stat(a.o.Path); err != nil || i.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Error("others can read the file", err)
	}
}

// The answer to a document gets lost, and the person changes the same policy.
func TestAnswerLost(t *testing.T) {
	h := newHome(t)
	a := newDevice(t, "One")
	a.edit(func(c *config.Config) {
		for i := range 400 {
			c.Policies[0].Domains = append(c.Policies[0].Domains, sumOf([]byte{byte(i), byte(i >> 8)})[:60]+".example")
		}
	})
	a.join(h, "A", nil)
	for i := range 2 {
		a.cut.Store(true)
		if err := a.Now(t.Context()); err == nil || a.cut.Load() {
			t.Fatal("nothing got lost", err)
		}
		if x, _ := h.store.Info(); x.Tag == "" {
			t.Fatal("it did not arrive")
		}
		a.edit(func(c *config.Config) { c.Policies[0].Domains[0] = fmt.Sprint("new", i, ".example") })
		a.now("One")
		if v := a.View(); len(v.Notes) != 0 {
			t.Errorf("%+v", v.Notes)
		}
		a.edit(func(c *config.Config) { c.Policies[0].Domains[1] = fmt.Sprint("other", i, ".example") })
	}
}

// With a connection that stays open: one that fails on the way does not leave it
// waiting for others, and what passes by itself is tried again.
func TestStuckAndWatching(t *testing.T) {
	was := stuckWait
	stuckWait = 100 * time.Millisecond
	h := newHome(t)
	t.Cleanup(func() { stuckWait = was }) // first of all: after the devices end
	a, b := newDevice(t, "One"), newDevice(t)
	t.Cleanup(b.Close)
	a.join(h, "A", nil)
	a.now("One")
	b.o.Watch = true
	var fail atomic.Bool
	dial := b.o.Dial
	b.o.Dial = func(ctx context.Context, c control.Computer) (net.Conn, error) {
		if fail.CompareAndSwap(true, false) {
			return nil, errors.New("no network")
		}
		return dial(ctx, c)
	}
	b.again()
	b.refuse = errors.New("disk full")
	b.join(h, "B", a)
	b.Start()
	eventually(t, "refused", func() bool { return strings.Contains(b.View().Problem, "disk full") })
	b.mu.Lock()
	b.refuse = nil
	b.mu.Unlock()
	eventually(t, "tried again", func() bool { return b.has() == "One" })
	b.mu.Lock()
	b.refuse = errors.New("disk full")
	b.mu.Unlock()
	a.edit(func(c *config.Config) { add(c, "Two") })
	a.now("One Two")
	eventually(t, "refused again", func() bool { return strings.Contains(b.View().Problem, "disk full") })
	b.mu.Lock()
	b.refuse = nil
	b.mu.Unlock()
	fail.Store(true)
	b.edit(func(c *config.Config) { add(c, "Mine") })
	b.NetworkChanged()
	eventually(t, "goes on", func() bool { return b.has() == "Mine One Two" && b.View().Problem == "" })
}

// The button fails for another reason than what is stuck: the loop goes on by
// itself, though its next try would be far away.
func TestButtonFails(t *testing.T) {
	h := newHome(t)
	a, b := newDevice(t, "One"), newDevice(t)
	t.Cleanup(b.Close)
	a.join(h, "A", nil)
	a.now("One")
	b.o.Watch = true
	var fail atomic.Bool
	dial := b.o.Dial
	b.o.Dial = func(ctx context.Context, c control.Computer) (net.Conn, error) {
		if fail.CompareAndSwap(true, false) {
			return nil, errors.New("no network")
		}
		return dial(ctx, c)
	}
	b.again()
	b.refuse = errors.New("disk full")
	b.join(h, "B", a)
	b.Start()
	eventually(t, "refused", func() bool { return strings.Contains(b.View().Problem, "disk full") })
	time.Sleep(200 * time.Millisecond) // it waits for others now
	b.mu.Lock()
	b.refuse = nil
	b.mu.Unlock()
	fail.Store(true)
	if err := b.Now(t.Context()); err == nil {
		t.Fatal("the button did not fail")
	}
	eventually(t, "goes on after the button", func() bool { return b.has() == "One" })
}

// What cannot be used is not asked for faster as the next try comes closer.
func TestStuckIsQuiet(t *testing.T) {
	was := stuckWait
	stuckWait = 1500 * time.Millisecond
	h := newHome(t)
	t.Cleanup(func() { stuckWait = was })
	a, b := newDevice(t, "One"), newDevice(t)
	t.Cleanup(b.Close)
	a.join(h, "A", nil)
	a.now("One")
	b.o.Watch = true
	b.again()
	b.Connect(h.pair("B")) // without the key
	b.Start()
	eventually(t, "it needs the key", func() bool { return b.View().Needs == NeedsKey })
	before := b.writes.Load()
	time.Sleep(3 * time.Second)
	if n := b.writes.Load() - before; n > 40 {
		t.Errorf("%d writes in 3 seconds", n)
	}
}

// A device without the key sees who hands it over, does not read the document
// again and again, and knows the way from away after a new start.
func TestWhatItHears(t *testing.T) {
	h := newHome(t)
	a, b := newDevice(t, "One"), newDevice(t)
	a.join(h, "A", nil)
	a.now("One")
	h.mu.Lock()
	h.tunnels.ServerPin = "pin"
	h.mu.Unlock()
	a.now("One")
	a.again()
	h.change(func(c *control.Config) { c.On = false })
	h.change(func(c *control.Config) { c.On = true })
	a.now("One")
	a.away.Store(true)
	a.NetworkChanged()
	if err := a.Now(t.Context()); err == nil || !strings.Contains(err.Error(), "not at home") {
		t.Error(err)
	}
	a.away.Store(false)
	if a.tunnels.ServerPin != "pin" {
		t.Error("the way from away was forgotten")
	}
	b.o.Watch = true
	b.again()
	b.Start()
	b.Connect(h.pair("B"))
	eventually(t, "it needs the key", func() bool { return b.View().Needs == NeedsKey })
	c, err := a.Client()
	if err != nil {
		t.Fatal(err)
	}
	var waits snakeypair.Waits
	defer waits.Close(errors.New("over"))
	st, err := c.GiveKey(t.Context(), &waits, "x")
	if err != nil || st.Error != "" {
		t.Fatal(st, err)
	}
	b.round(t.Context())
	if v := b.View(); v.KeyFrom != "A" || v.Needs != NeedsKey {
		t.Errorf("%+v", v)
	}
	b.Sync.mu.Lock()
	stuck := b.Sync.stuck
	b.Sync.mu.Unlock()
	if stuck.tag == "" || stuck.err == nil {
		t.Error("it would read the document again")
	}
	key, _ := a.Key()
	b.TakeKey(key)
	eventually(t, "B has One", func() bool { return b.has() == "One" })
}

// A round that takes long does not keep an app waiting.
func TestNowEnds(t *testing.T) {
	h := newHome(t)
	a := newDevice(t, "One")
	a.join(h, "A", nil)
	a.one <- struct{}{}
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer stop()
	if err := a.Now(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
	<-a.one
	a.now("One")
}
