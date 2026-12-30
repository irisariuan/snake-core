package daemon

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/snakey"
	"github.com/irisariuan/snake-core/snakey/snakeytest"
	"golang.zx2c4.com/wireguard/tun"
)

// watchSys is a fake platform with a device and a real network that the
// test switches: on, off, or to another network.
type watchSys struct {
	fakeSys
	dev     *platform.ChanDevice
	changes chan struct{}

	mu      sync.Mutex
	offline bool
	network int // which network the device is on
	seen    int // the network at the last Refresh
	looks   atomic.Int32
}

func newWatchSys() *watchSys {
	return &watchSys{dev: platform.NewChanDevice("test0", platform.MTU, 64, func([]byte) {}), changes: make(chan struct{}, 1)}
}

func (s *watchSys) Device() tun.Device { return s.dev }

func (s *watchSys) Refresh() (bool, error) {
	s.looks.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offline {
		return false, platform.ErrNoNetwork
	}
	changed := s.network != s.seen
	s.seen = s.network
	return changed, nil
}

func (s *watchSys) Offline() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.offline
}

func (s *watchSys) Changes() <-chan struct{} { return s.changes }

// set changes the network and tells the watcher, as the system does.
func (s *watchSys) set(offline bool, network int) {
	s.mu.Lock()
	s.offline, s.network = offline, network
	s.mu.Unlock()
	select {
	case s.changes <- struct{}{}:
	default:
	}
}

// allowedSnakey starts a server and returns the configuration of a
// device it allows.
func allowedSnakey(t *testing.T) (*snakeytest.Server, string) {
	t.Helper()
	srv, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	c, err := snakey.Import(srv.Invite, "test mac")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Allow(c.Pin); err != nil {
		t.Fatal(err)
	}
	if err := srv.AllowMamba(c.Pin, c.Mamba.Pub); err != nil {
		t.Fatal(err)
	}
	return srv, c.Text()
}

func saveConfig(t *testing.T, tunnels ...config.Tunnel) string {
	t.Helper()
	cfg := config.Default()
	cfg.Tunnels = tunnels
	for i, tn := range tunnels {
		cfg.Policies = append(cfg.Policies, config.Policy{ID: i + 1, Name: tn.Name, Enabled: true, Tunnels: []string{tn.ID}})
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "client.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func tunnelState(d *Daemon, id string) TunnelStatus {
	for _, ts := range d.Status().Tunnels {
		if ts.ID == id {
			return ts
		}
	}
	return TunnelStatus{}
}

func waitFor(t *testing.T, within time.Duration, what string, ok func() bool) time.Duration {
	t.Helper()
	began := time.Now()
	for time.Since(began) < within {
		if ok() {
			return time.Since(began)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("not within %v: %s", within, what)
	return 0
}

// Start returns at once even when a tunnel's server does not let the
// device in (measured before: Start took 10 s for this tunnel, 5 s for a
// silent server, up to 30 s for OpenVPN, and the helper's API did not
// answer meanwhile). A tunnel that is up is used while the other still
// tries.
func TestStartDoesNotWaitForTunnels(t *testing.T) {
	_, good := allowedSnakey(t)
	srv2, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	refused, err := snakey.Import(srv2.Invite, "not allowed")
	if err != nil {
		t.Fatal(err)
	}
	path := saveConfig(t,
		config.Tunnel{ID: "good", Name: "Good", Type: config.TypeSnakey, Enabled: true, Conf: good},
		config.Tunnel{ID: "refused", Name: "Refused", Type: config.TypeSnakey, Enabled: true, Conf: refused.Text()})

	sys := newWatchSys()
	began := time.Now()
	d, err := Start(path, sys, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		d.Close()
		d.applying.Lock() // the refused one is no longer tried
	}()
	took := time.Since(began)
	if took > time.Second {
		t.Fatalf("Start took %v", took)
	}
	t.Logf("Start returned after %v", took)
	if ts := tunnelState(d, "refused"); ts.Error != "starting" {
		t.Fatalf("right after Start: %+v", ts)
	}
	up := waitFor(t, 5*time.Second, "the good tunnel is used", func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		_, ok := d.tunnels["good"]
		return ok
	})
	t.Logf("good tunnel in use after %v", up)
	if ts := tunnelState(d, "good"); !ts.Running || ts.Error != "" {
		t.Fatalf("good: %+v", ts)
	}
}

// With no network, tunnels are not tried; when it comes back they
// connect at once. A session that drops while offline is not dialled
// again until then.
func TestOfflineTunnelsWait(t *testing.T) {
	_, good := allowedSnakey(t)
	path := saveConfig(t, config.Tunnel{ID: "snk", Name: "S", Type: config.TypeSnakey, Enabled: true, Conf: good})

	sys := newWatchSys()
	sys.offline = true // started before Wi-Fi joined
	var dials atomic.Int32
	logf := func(f string, a ...any) {
		if strings.Contains(f, "ready after") || strings.Contains(f, "connected over") {
			dials.Add(1)
		}
		t.Logf(f, a...)
	}
	d, err := Start(path, sys, logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.WatchNetwork(ctx, time.Hour) // only the system's signals

	waitFor(t, time.Second, "status says offline", func() bool {
		st := d.Status()
		return st.Offline && tunnelState(d, "snk").Error == errOffline.Error()
	})
	time.Sleep(300 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("%d tries with no network", n)
	}

	sys.set(false, 1)
	back := waitFor(t, 3*time.Second, "connected after the network came", func() bool {
		ts := tunnelState(d, "snk")
		return ts.Running && ts.Error == ""
	})
	t.Logf("connected %v after the network came", back)
	if d.Status().Offline {
		t.Fatal("still offline")
	}

	// Gone again: the session is left (it may survive a short gap), but
	// once it ends nothing is dialled.
	sys.set(true, 1)
	waitFor(t, time.Second, "offline again", func() bool { return d.Status().Offline })
	d.mu.Lock()
	tun := d.tunnels["snk"].(snakeyTunnel)
	d.mu.Unlock()
	tun.Reconnect() // the session ends, as a dead link would end it
	time.Sleep(1500 * time.Millisecond)
	if p := tunnelState(d, "snk").Error; p != snakey.OfflineProblem {
		t.Fatalf("offline, the tunnel says %q", p)
	}
	n := dials.Load()
	time.Sleep(time.Second)
	if dials.Load() != n {
		t.Fatal("dialled with no network")
	}

	// Back on another network: connects at once.
	sys.set(false, 2)
	back = waitFor(t, 3*time.Second, "connected on the new network", func() bool {
		ts := tunnelState(d, "snk")
		return ts.Running && ts.Error == ""
	})
	t.Logf("connected %v after the new network came", back)
}

// A change the system signals is looked at at once, not at the next
// interval.
func TestNetworkChangeSeenAtOnce(t *testing.T) {
	path := saveConfig(t)
	sys := newWatchSys()
	d, err := Start(path, sys, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.WatchNetwork(ctx, time.Hour)
	sys.set(false, 7)
	waitFor(t, 2*time.Second, "the change was looked at", func() bool { return sys.looks.Load() > 0 })
}

// The helper tells the engine which tunnels are on their way, so their
// policies never go out directly meanwhile (engine
// TestNoLeakWhileTunnelWaits shows the effect): from Start until each
// tunnel is up, the whole time there is no network, and for Settle after
// the network changed or came back. A tunnel that failed to open is not
// waited for: the kill switch settings decide.
func TestTunnelsWaitAcrossNetworkChanges(t *testing.T) {
	_, good := allowedSnakey(t)
	path := saveConfig(t,
		config.Tunnel{ID: "snk", Name: "S", Type: config.TypeSnakey, Enabled: true, Conf: good},
		config.Tunnel{ID: "bad", Name: "B", Type: config.TypeOpenVPN, Enabled: true, Conf: "client\nremote 192.0.2.1 1194\n"})
	sys := newWatchSys()
	d, err := Start(path, sys, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	waiting := func(id string) (bool, time.Time) {
		d.mu.Lock()
		defer d.mu.Unlock()
		u, ok := d.waiting[id]
		return ok && (u.IsZero() || time.Now().Before(u)), u
	}
	if w, u := waiting("snk"); !w || !u.IsZero() {
		t.Fatalf("right after Start: waiting %v until %v", w, u)
	}
	waitFor(t, 5*time.Second, "both tunnels opened or failed", func() bool {
		return tunnelState(d, "snk").Running && tunnelState(d, "bad").Error != "starting"
	})
	if w, u := waiting("snk"); !w || time.Until(u) < Settle-2*time.Second {
		t.Fatalf("just up: waiting %v until %v", w, u)
	}
	if w, _ := waiting("bad"); w {
		t.Fatalf("a tunnel that failed (%s) is still waited for", tunnelState(d, "bad").Error)
	}

	d.setOffline(true)
	for _, id := range []string{"snk", "bad"} {
		if w, u := waiting(id); !w || !u.IsZero() {
			t.Fatalf("offline, %s: waiting %v until %v", id, w, u)
		}
	}
	d.setOffline(false)
	if w, u := waiting("snk"); !w || u.IsZero() || time.Until(u) < Settle-2*time.Second {
		t.Fatalf("back online: waiting %v until %v", w, u)
	}

	d.mu.Lock()
	d.waiting["snk"] = time.Now().Add(-time.Second) // long settled
	d.mu.Unlock()
	d.NetworkChanged()
	if w, _ := waiting("snk"); !w {
		t.Fatal("not waited for after a network change")
	}
}

// phoneSys is a platform that does not follow the network itself, as on
// phones: the app tells the core with SetOnline.
type phoneSys struct {
	fakeSys
	dev *platform.ChanDevice
}

func (s *phoneSys) Device() tun.Device { return s.dev }

// On phones only the app knows whether there is a network. A wake while
// the app said offline must leave the core offline: the tunnels keep
// waiting and nothing is dialled until the app says the network is back.
func TestWokeKeepsAppOffline(t *testing.T) {
	_, good := allowedSnakey(t)
	path := saveConfig(t, config.Tunnel{ID: "snk", Name: "S", Type: config.TypeSnakey, Enabled: true, Conf: good})
	sys := &phoneSys{dev: platform.NewChanDevice("test0", platform.MTU, 64, func([]byte) {})}
	if _, ok := any(sys).(platform.NetworkWatcher); ok {
		t.Fatal("phoneSys must not watch the network")
	}
	var dials atomic.Int32
	logf := func(f string, a ...any) {
		if strings.Contains(f, "ready after") || strings.Contains(f, "connected over") {
			dials.Add(1)
		}
		t.Logf(f, a...)
	}
	d, err := Start(path, sys, logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	waitFor(t, 3*time.Second, "connected", func() bool { return tunnelState(d, "snk").Running })

	d.SetOnline(false)
	waitFor(t, time.Second, "offline", func() bool { return d.Status().Offline })
	n := dials.Load()

	d.Woke(time.Minute)
	if !d.Status().Offline {
		t.Fatal("a wake marked the core online although the app said offline")
	}
	time.Sleep(time.Second)
	if got := dials.Load(); got != n {
		t.Fatalf("dialled %d time(s) after a wake with no network", got-n)
	}

	// The app says the network is back: the tunnel connects at once.
	d.SetOnline(true)
	waitFor(t, 3*time.Second, "connected again", func() bool {
		ts := tunnelState(d, "snk")
		return !d.Status().Offline && ts.Running && ts.Error == ""
	})
	// Online, a wake still renews the sessions and stays online.
	d.Woke(time.Minute)
	if d.Status().Offline {
		t.Fatal("online wake went offline")
	}
	waitFor(t, 3*time.Second, "connected after an online wake", func() bool {
		ts := tunnelState(d, "snk")
		return ts.Running && ts.Error == ""
	})
}

// On phones the app says when the device moved to another network
// (Wi-Fi to mobile data with no gap between). Tunnels that failed on the
// old network are tried again at once on the new one, as when the
// network comes back, instead of waiting for their own retry.
func TestNetworkChangedReopensFailedTunnels(t *testing.T) {
	path := saveConfig(t, config.Tunnel{ID: "bad", Name: "B", Type: config.TypeOpenVPN, Enabled: true, Conf: "client\nremote 192.0.2.1 1194\n"})
	sys := &phoneSys{dev: platform.NewChanDevice("test0", platform.MTU, 64, func([]byte) {})}
	var reopens atomic.Int32
	logf := func(f string, a ...any) {
		if strings.Contains(f, "that were not running") {
			reopens.Add(1)
		}
		t.Logf(f, a...)
	}
	d, err := Start(path, sys, logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	waitFor(t, 5*time.Second, "the tunnel failed", func() bool {
		e := tunnelState(d, "bad").Error
		return e != "" && e != "starting"
	})
	n := reopens.Load()
	d.NetworkChanged()
	waitFor(t, 3*time.Second, "the failed tunnel tried again", func() bool { return reopens.Load() > n })
}

// Many network changes while a reopen still waits for its turn (an
// apply or an earlier open holds it) add no further reopens: the waiting
// one looks at the state when it runs. A change after it started gets
// its own.
func TestReopensCoalesce(t *testing.T) {
	path := saveConfig(t, config.Tunnel{ID: "bad", Name: "B", Type: config.TypeOpenVPN, Enabled: true, Conf: "client\nremote 192.0.2.1 1194\n"})
	sys := &phoneSys{dev: platform.NewChanDevice("test0", platform.MTU, 64, func([]byte) {})}
	var reopens atomic.Int32
	logf := func(f string, a ...any) {
		if strings.Contains(f, "that were not running") {
			reopens.Add(1)
		}
		t.Logf(f, a...)
	}
	d, err := Start(path, sys, logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	failed := func() bool {
		e := tunnelState(d, "bad").Error
		return e != "" && e != "starting"
	}
	waitFor(t, 5*time.Second, "the tunnel failed", failed)

	d.applying.Lock() // as a long apply would
	for range 5 {
		d.NetworkChanged()
	}
	time.Sleep(100 * time.Millisecond)
	d.applying.Unlock()
	waitFor(t, 3*time.Second, "one reopen", func() bool { return reopens.Load() == 1 && failed() })
	time.Sleep(300 * time.Millisecond)
	if n := reopens.Load(); n != 1 {
		t.Fatalf("%d reopens for one burst", n)
	}
	d.NetworkChanged()
	waitFor(t, 3*time.Second, "a later change reopens again", func() bool { return reopens.Load() == 2 })
}

type protectSys struct {
	*watchSys
	protects atomic.Int32
}

func (s *protectSys) Protect(netip.Addr) error { s.protects.Add(1); return nil }

// Close ends the tries to open a tunnel, and no route is made after it: the
// system's own Close has just taken them away.
func TestCloseEndsOpening(t *testing.T) {
	_, conf := allowedSnakey(t)
	conf = strings.ReplaceAll(conf, "127.0.0.1", "192.0.2.1") // answers nothing
	path := saveConfig(t, config.Tunnel{ID: "snk", Name: "S", Type: config.TypeSnakey, Enabled: true, Conf: conf})
	sys := &protectSys{watchSys: newWatchSys()}
	d, err := Start(path, sys, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "it is being opened", func() bool { return sys.protects.Load() > 0 })
	began := time.Now()
	d.Close()
	n := sys.protects.Load()
	d.applying.Lock() // no tunnel is being opened any more
	d.applying.Unlock()
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("the tries went on for %v", took)
	}
	if err := d.protect(netip.MustParseAddr("192.0.2.1")); !errors.Is(err, ErrClosed) || sys.protects.Load() != n {
		t.Errorf("a route after Close: %v", err)
	}
}

// A try for the network before that fails when the next one is there leaves
// the tunnel on its way: it is opened again as soon as the others are done,
// and until then its policies' traffic does not go out directly.
func TestFailedOpenBeforeReopenWaits(t *testing.T) {
	path := saveConfig(t, config.Tunnel{ID: "snk", Name: "S", Type: config.TypeSnakey, Enabled: true, Conf: "not one"},
		config.Tunnel{ID: "off", Name: "O", Type: config.TypeSnakey, Conf: "not one"})
	d, err := Start(path, newWatchSys(), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	waits := func(id string) bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		_, ok := d.waiting[id]
		return ok
	}
	d.applying.Lock()
	d.queueReopen() // waits for applying
	d.mu.Lock()
	cfg := d.cfg
	d.mu.Unlock()
	d.publish(cfg, "snk", nil, errors.New("no answer"))
	if ts := tunnelState(d, "snk"); !waits("snk") || ts.Error != "starting" {
		t.Errorf("before it is opened again: %+v", ts)
	}
	// Nothing opens a switched-off one again: it must not wait for ever.
	d.publish(cfg, "off", nil, errors.New("switched off"))
	if ts := tunnelState(d, "off"); waits("off") || ts.Error != "switched off" {
		t.Errorf("switched off: %+v", ts)
	}
	d.applying.Unlock()
	waitFor(t, 3*time.Second, "it failed again", func() bool { return !waits("snk") && tunnelState(d, "snk").Error != "starting" })
}

// Where the system tells of every change it is looked at seldom, else at
// every interval; soon again after a change, or when a look failed.
func TestLookPause(t *testing.T) {
	const every = 3 * time.Second
	for _, c := range []struct {
		told, offline, again bool
		want                 time.Duration
	}{
		{false, false, false, every},
		{false, true, false, every},
		{true, false, true, every},
		{true, true, true, every},
		{true, true, false, lookOffline},
		{true, false, false, lookCalm},
	} {
		if got := lookPause(every, c.told, c.offline, c.again); got != c.want {
			t.Errorf("told %v, offline %v, again %v: %v, want %v", c.told, c.offline, c.again, got, c.want)
		}
	}
	if got := lookPause(time.Hour, true, false, false); got != time.Hour {
		t.Errorf("a longer interval became %v", got)
	}
}

// tellSys is a watchSys whose system tells of every change, until it stops.
type tellSys struct {
	*watchSys
	tells atomic.Bool
}

func (s *tellSys) TellsChanges() bool { return s.tells.Load() }

func TestTellingSystemIsLeftAlone(t *testing.T) {
	path := saveConfig(t)
	sys := &tellSys{watchSys: newWatchSys()}
	sys.tells.Store(true)
	d, err := Start(path, sys, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const every = 20 * time.Millisecond
	go d.WatchNetwork(ctx, every)
	// The first look comes soon, then none for a long while.
	waitFor(t, 2*time.Second, "the first look", func() bool { return sys.looks.Load() == 1 })
	time.Sleep(15 * every)
	if n := sys.looks.Load(); n != 1 {
		t.Fatalf("%d looks while nothing changed, want 1", n)
	}
	// A change is looked at at once, and once more.
	sys.set(false, 5)
	waitFor(t, 2*time.Second, "two looks after a change", func() bool { return sys.looks.Load() == 3 })
	time.Sleep(15 * every)
	if n := sys.looks.Load(); n != 3 {
		t.Fatalf("%d looks, want 3", n)
	}
	// It stopped telling: back to every interval.
	sys.tells.Store(false)
	sys.set(false, 6)
	waitFor(t, 2*time.Second, "looks at every interval", func() bool { return sys.looks.Load() > 8 })
}
