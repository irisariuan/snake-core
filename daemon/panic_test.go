package daemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// A change that panics (a mistake in how a rule is read) leaves no lock
// behind: phones go on after it (mobile.Core.Call).
func TestChangePanics(t *testing.T) {
	d := &Daemon{path: filepath.Join(t.TempDir(), "config.json"), cfg: config.Default()}
	fails := func(do func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		do()
	}
	fails(func() { d.changeConfig(func() (*config.Config, error) { panic("a mistake") }) })
	if !d.cfgMu.TryLock() {
		t.Error("no configuration can be saved any more")
	}
	// A plain panic: on Windows a nil pointer ends the whole test, see
	// hookSys.
	defer func(f func(*config.Config, decide.ASNPrefixes) *decide.Engine) { compile = f }(compile)
	compile = func(*config.Config, decide.ASNPrefixes) *decide.Engine { panic("a mistake") }
	d.mu.Lock()
	fails(func() { d.decideLocked(d.cfg) })
	if !d.mu.TryLock() {
		t.Error("the status hangs")
	}
}

// brokenSys has a mistake where a WireGuard tunnel opens, and counts the
// connections that go out beside the tunnels.
type brokenSys struct {
	*watchSys
	broken atomic.Bool
	direct atomic.Int32
}

func (s *brokenSys) Protect(netip.Addr) error {
	if s.broken.Load() {
		panic("a mistake about secret.example")
	}
	return nil
}

func (s *brokenSys) DialDirect(context.Context, string, netip.AddrPort) (net.Conn, error) {
	s.direct.Add(1)
	return nil, errors.New("direct")
}

// badClose is a tunnel with a mistake where it closes.
type badClose struct{ running }

func (badClose) Close() { panic("a mistake") }

func wgConf() string {
	key := base64.StdEncoding.EncodeToString(append(make([]byte, 31), 1))
	return "[Interface]\nPrivateKey = " + key + "\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = " + key + "\nEndpoint = 192.0.2.1:9\nAllowedIPs = 0.0.0.0/0\n"
}

// A tunnel that panics while it opens or restarts fails alone: the process
// (on phones the VPN) goes on, and its policy's kill switch holds.
func TestTunnelPanics(t *testing.T) {
	path := saveConfig(t, config.Tunnel{ID: "a", Name: "a", Type: config.TypeWireGuard, Conf: wgConf(), Enabled: true})
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	on := true
	cfg.Policies[0].KillSwitch, cfg.Policies[0].AllTraffic = &on, true
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	sys := &brokenSys{watchSys: newWatchSys()}
	sys.broken.Store(true)
	log := NewLog(t.Logf)
	d, err := StartLog(path, sys, log)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// left fails when a WireGuard session still runs. One that is ending
	// (an earlier test's too) gets time for it.
	left := func(when string) {
		t.Helper()
		b := make([]byte, 1<<22)
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if !strings.Contains(string(b[:runtime.Stack(b, true)]), "wireguard/device.(*") {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%s: a WireGuard session was left behind", when)
			}
		}
	}

	opened := func(when string, ok bool) {
		t.Helper()
		d.applying.Lock() // the open has ended
		d.applying.Unlock()
		want := ""
		if !ok {
			want = ErrMistake.Error()
		}
		if ts := tunnelState(d, "a"); ts.Running != ok || ts.Error != want {
			t.Fatalf("%s: %+v", when, ts)
		}
		d.mu.Lock()
		_, waits := d.waiting["a"]
		d.mu.Unlock()
		if waits != ok {
			t.Fatalf("%s: waiting = %v", when, waits)
		}
		if ok {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if c, err := d.eng.DialOwn(ctx, netip.AddrPort{}, "198.51.100.7", 443); err == nil {
			c.Close()
			t.Fatalf("%s: a connection went out", when)
		}
		if n := sys.direct.Load(); n != 0 {
			t.Fatalf("%s: %d connections tried to go out beside the tunnel", when, n)
		}
	}
	opened("start", false)
	left("start")
	if err := d.RestartTunnel("a"); err != ErrMistake {
		t.Fatalf("restart: %v", err)
	}
	opened("restart", false)

	sys.broken.Store(false)
	if err := d.RestartTunnel("a"); err != nil {
		t.Fatal(err)
	}
	opened("the next restart", true)

	d.mu.Lock()
	old := d.tunnels["a"]
	d.tunnels["a"] = badClose{old}
	d.mu.Unlock()
	defer old.Close()
	if err := d.RestartTunnel("a"); err != ErrMistake {
		t.Fatalf("closing the old one: %v", err)
	}
	opened("closing the old one", false)

	// A new configuration whose old tunnel does not close still opens.
	if err := d.RestartTunnel("a"); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	old2 := d.tunnels["a"]
	d.tunnels["a"] = badClose{old2}
	d.mu.Unlock()
	defer old2.Close()
	if err := d.SetConfig(d.Config()); err != nil {
		t.Fatal(err)
	}
	opened("a new configuration", true)

	// Offline, a tunnel that does not open waits for a network.
	d.setOffline(true)
	sys.broken.Store(true)
	if err := d.RestartTunnel("a"); err != errOffline {
		t.Fatalf("offline: %v", err)
	}
	d.mu.Lock()
	until, waits := d.waiting["a"]
	d.mu.Unlock()
	if ts := tunnelState(d, "a"); !waits || !until.IsZero() || ts.Error != errOffline.Error() {
		t.Fatalf("offline: waits %v until %v, %+v", waits, until, ts)
	}

	for _, l := range log.After(0) {
		if strings.Contains(l.Text, "secret") {
			t.Errorf("the log says too much: %s", l.Text)
		}
	}
}

// hookSys has a mistake in each thing that the tunnel libraries' hooks
// ask of it. They are plain panics on purpose: on Windows a nil pointer is
// an exception that the system delivers on the goroutine's own stack, and Go
// ends the process when little of that is left (runtime.sigtrampgo).
type hookSys struct{ *watchSys }

func (hookSys) Mark() uint32             { panic("a mistake") }
func (hookSys) Protect(netip.Addr) error { panic("a mistake") }
func (hookSys) DialDirect(context.Context, string, netip.AddrPort) (net.Conn, error) {
	panic("a mistake")
}
func (hookSys) ListenControl(string, string, syscall.RawConn) error { panic("a mistake") }

func (hookSys) ListenFollowsNetwork() bool { return false }

var _ platform.ListenControl = hookSys{}

type rawConn struct{ syscall.RawConn }

func (rawConn) Control(f func(fd uintptr)) error { f(0); return nil }

// The hooks that the tunnel libraries call from their own goroutines answer
// with an error.
func TestHooksPanic(t *testing.T) {
	log := NewLog(t.Logf)
	d := &Daemon{sys: hookSys{newWatchSys()}, logf: log.Logf}
	addr := netip.MustParseAddr("192.0.2.1")
	o := d.snakeyOptions(t.Logf, false)
	for what, err := range map[string]error{
		"a server's address":    o.Protect(addr),
		"a socket":              o.Control("tcp", "", rawConn{}),
		"a socket that listens": o.Bind("udp", "", rawConn{}),
		"a socket for OpenVPN":  d.protectOpenVPN("a", 0, addr),
	} {
		if err != ErrMistake {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := d.lookup(context.Background(), "vpn.example"); err == nil {
		t.Error("a name was found")
	}
	if l := log.After(0); len(l) < 5 || !strings.HasPrefix(l[4].Text, "looking up a server: a mistake in Snake") {
		t.Errorf("the lookup did not get to the mistake: %+v", l)
	}
}

// brokenSocketSys is a phone with a mistake in how sockets are kept out of
// the tunnel, which wireguard-go asks for on a goroutine of its own.
type brokenSocketSys struct{ *watchSys }

func (brokenSocketSys) ProtectSocket(int) error { panic("a mistake") }

func TestWireGuardSocketPanics(t *testing.T) {
	d := &Daemon{sys: brokenSocketSys{newWatchSys()}, logf: t.Logf}
	for range 20 {
		if tun, err := d.openAfter(nil, config.Tunnel{ID: "a", Type: config.TypeWireGuard, Conf: wgConf()}); err == nil {
			tun.Close()
			t.Fatal("it opened with a socket that is not kept out of the tunnel")
		}
	}
}

// A tunnel that is switched off does not wait for a network: it would for
// ever, and hold its policy's traffic.
func TestSwitchedOffWhileOffline(t *testing.T) {
	path := saveConfig(t, config.Tunnel{ID: "a", Name: "a", Type: config.TypeWireGuard, Conf: wgConf()})
	d, err := Start(path, newWatchSys(), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.applying.Lock() // the start has ended
	d.applying.Unlock()
	d.setOffline(true)
	if err := d.SetConfig(d.Config()); err != nil {
		t.Fatal(err)
	}
	d.setOffline(false)
	d.reopenMissing()
	d.mu.Lock()
	_, waits := d.waiting["a"]
	d.mu.Unlock()
	if ts := tunnelState(d, "a"); waits || ts.Error != "switched off" {
		t.Fatalf("waits %v, %+v", waits, ts)
	}
}

// Rules that panic when they are compiled are never saved, and stored ones
// (an older version took them) fail the start without ending the process.
func TestRulesThatPanic(t *testing.T) {
	path := saveConfig(t)
	log := NewLog(t.Logf)
	d, err := StartLog(path, newWatchSys(), log)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	off, err := NewOffline(path, log)
	if err != nil {
		t.Fatal(err)
	}
	was, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func(a func(*config.Config, decide.ASNPrefixes), b func(*config.Config, decide.ASNPrefixes) *decide.Engine) {
		compileAll, compile = a, b
	}(compileAll, compile)
	compileAll = func(*config.Config, decide.ASNPrefixes) { panic("a mistake about secret.example") }
	compile = func(*config.Config, decide.ASNPrefixes) *decide.Engine { panic("a mistake about secret.example") }

	stopped := &Switch{path: path, log: log, logf: log.Logf}
	for name, h := range map[string]http.Handler{"running": d.Handler(), "a phone's, stopped": off.Handler(), "a computer's, stopped": stopped.Handler()} {
		cfg := config.Default()
		cfg.Policies = []config.Policy{{ID: 7, Name: "new", Action: config.ActionDirect, Domains: []string{"secret.example"}}}
		body, _ := json.Marshal(cfg)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("PUT", "/v1/config", bytes.NewReader(body)))
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), ErrMistake.Error()) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if now, _ := os.ReadFile(path); !bytes.Equal(now, was) {
			t.Errorf("%s: the rules were stored", name)
		}
	}
	if n := len(d.Config().Policies); n != 0 {
		t.Errorf("%d policies are in use", n)
	}

	if _, err := StartLog(path, newWatchSys(), log); err != ErrMistake {
		t.Errorf("start: %v", err)
	}
	off, err = NewOffline(path, log)
	if err != nil {
		t.Fatalf("the app cannot open to change them: %v", err)
	}
	if u := off.Status().Unsupported; len(u) != 1 || u[0] != ErrMistake.Error() {
		t.Errorf("status: %q", u)
	}
	for _, l := range log.After(0) {
		if strings.Contains(l.Text, "secret") {
			t.Errorf("the log says too much: %s", l.Text)
		}
	}
}

// What a running phone does by itself catches its mistakes too, and leaves
// no lock behind.
func TestRunningPanics(t *testing.T) {
	tunnel := config.Tunnel{ID: "a", Name: "a", Type: config.TypeWireGuard, Conf: wgConf()}
	path := saveConfig(t, tunnel)
	d, err := Start(path, newWatchSys(), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.applying.Lock() // the start has ended
	d.applying.Unlock()
	defer func(f func(*config.Config, decide.ASNPrefixes) *decide.Engine) { compile = f }(compile)
	was := d.eng.Rules()
	compile = func(*config.Config, decide.ASNPrefixes) *decide.Engine { panic("a mistake") }
	if err := d.useASN(); err != ErrMistake || d.eng.Rules() != was {
		t.Errorf("a new address list: %v", err)
	}
	d.Config() // hangs with the lock left behind

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	caught := false
	alone := &Daemon{path: path, cfg: cfg, logf: func(f string, a ...any) {
		if strings.Contains(f, "took the server's new invite") {
			panic("a mistake")
		}
		caught = caught || strings.Contains(f, "a mistake in Snake")
	}}
	alone.takeInvite("a", cfg.Tunnels[0].Conf, "new")
	if !caught || !alone.cfgMu.TryLock() || !alone.mu.TryLock() {
		t.Errorf("a new invite: caught %v, or a lock was left behind", caught)
	}
}

// A list that the core fails with counts as not there; the others come.
func TestAddressListPanics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"data":{"prefixes":[{"prefix":"`+map[string]string{"/64500": "198.51.100.0/24", "/64501": "203.0.113.0/24"}[r.URL.Path]+`"}]}}`)
	}))
	defer srv.Close()
	defer func(f func([]netip.Prefix) *decide.Prefixes) { newPrefixes = f }(newPrefixes)
	was := newPrefixes
	newPrefixes = func(all []netip.Prefix) *decide.Prefixes {
		if len(all) > 0 && all[0].String() == "198.51.100.0/24" {
			panic("a mistake")
		}
		return was(all)
	}
	l := asnLists{dir: t.TempDir(), url: srv.URL + "/%d"}
	if ok, err := l.download(64500, srv.Client()); ok || err == nil || l.prefixes(64500) != nil || l.due(64500, time.Now()) {
		t.Errorf("the bad list: %v %v", ok, err)
	}
	if ok, err := l.download(64501, srv.Client()); !ok || l.prefixes(64501).Len() != 1 {
		t.Errorf("the good one: %v", err)
	}
}
