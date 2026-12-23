package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/snakey"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// plat is the engine's platform in the tests: direct connections are
// plain dials, and no program is known.
type plat struct{}

func (plat) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, dst.String())
}

func (plat) App(string, netip.AddrPort, netip.AddrPort) config.App { return config.App{} }

// lanAddr is an address of this machine that is not loopback: the
// server refuses to let devices reach this machine's loopback.
func lanAddr(t *testing.T) netip.Addr {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			if ip := p.Addr(); ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				return ip
			}
		}
	}
	t.Skip("no IPv4 address other than loopback")
	return netip.Addr{}
}

// freePort is a port free for UDP and for TCP: the server uses one
// number for both.
func freePort(t *testing.T) int {
	t.Helper()
	for i := range 100 {
		// Windows hands out ports of one kind in a row and reserves whole
		// ranges for the other, so UDP and TCP choose in turn.
		var port int
		if i%2 == 0 {
			l, err := net.Listen("tcp4", ":0")
			if err != nil {
				t.Fatal(err)
			}
			port = l.Addr().(*net.TCPAddr).Port
			c, err := net.ListenPacket("udp4", ":"+strconv.Itoa(port))
			l.Close()
			if err != nil {
				continue
			}
			c.Close()
		} else {
			c, err := net.ListenPacket("udp4", ":0")
			if err != nil {
				t.Fatal(err)
			}
			port = c.LocalAddr().(*net.UDPAddr).Port
			l, err := net.Listen("tcp4", ":"+strconv.Itoa(port))
			c.Close()
			if err != nil {
				continue
			}
			l.Close()
		}
		return port
	}
	t.Fatal("no port free for both UDP and TCP")
	return 0
}

// logf is t.Logf until the test ends. Handlers of connections that a
// server or tunnel has closed may still log a moment later, and a test
// that has ended must not be logged to (the race detector sees it).
func logf(t *testing.T) func(string, ...any) {
	var mu sync.Mutex
	over := false
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		over = true
	})
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if !over {
			t.Logf(format, args...)
		}
	}
}

type world struct {
	t        *testing.T
	eng      *engine.Engine
	srv      *Server
	conf     *config.Server
	mu       sync.Mutex
	controls []string
}

func newWorld(t *testing.T, mutate func(*config.Server)) *world {
	t.Helper()
	// The test hosts listen on this machine's own address, which
	// devices may not reach: here it stands in for another host.
	interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	t.Cleanup(func() { interfaceAddrs = net.InterfaceAddrs })
	w := &world{t: t, eng: engine.New(plat{})}
	w.srv = New(Options{
		Handler: w.eng,
		Control: func(network, address string, _ syscall.RawConn) error {
			w.mu.Lock()
			w.controls = append(w.controls, network+" "+address)
			w.mu.Unlock()
			return nil
		},
		Resolver: func() (netip.AddrPort, bool) { return netip.AddrPort{}, false },
		Logf:     logf(t),
	})
	// Before Apply, which may start it and still fail.
	t.Cleanup(w.srv.Close)
	w.eng.SetDevices(w.srv.Device)
	w.conf = &config.Server{On: true, Host: "127.0.0.1", Port: freePort(t), MambaPort: freePort(t)}
	if mutate != nil {
		mutate(w.conf)
	}
	if _, err := Fill(w.conf); err != nil {
		t.Fatal(err)
	}
	if err := w.srv.Apply(w.conf); err != nil {
		t.Fatal(err)
	}
	return w
}

// join imports the server's invite as a device called name, lets it in
// and connects it with the transports given (nil: the invite's order).
func (w *world) join(name string, transports ...string) *snakey.Tunnel {
	t := w.t
	t.Helper()
	st := w.srv.Status()
	if st.Invite == "" {
		t.Fatalf("no invite: %s", st.InviteError)
	}
	c, err := snakey.Import(st.Invite, name)
	if err != nil {
		t.Fatal(err)
	}
	if transports != nil {
		c.Transports = transports
	}
	w.conf.Devices = append(w.conf.Devices, config.ServerDevice{Name: name, Pin: c.Pin, MambaKey: c.MambaPub()})
	if _, err := Fill(w.conf); err != nil {
		t.Fatal(err)
	}
	if err := w.srv.Apply(w.conf); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tun, err := snakey.Open(ctx, c.Text(), snakey.Options{Logf: logf(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tun.Close() })
	return tun
}

// echo serves TCP connections on a LAN address of this machine, sending
// back what it gets.
func echo(t *testing.T) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", netip.AddrPortFrom(lanAddr(t), 0).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

func roundTrip(t *testing.T, tun *snakey.Tunnel, dst netip.AddrPort) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := tun.DialContext(ctx, "tcp", dst.String())
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	msg := bytes.Repeat([]byte("snake server "), 1000)
	go c.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("the echo came back changed")
	}
	return nil
}

// A device connected over each protocol reaches a host through the
// engine, which sees the device as the connection's app.
func TestDeviceReachesHostThroughEngine(t *testing.T) {
	for _, tc := range []struct {
		proto  string
		mutate func(*config.Server)
	}{
		{"mamba", nil},
		{"quic", nil},
		{"cobra", func(c *config.Server) { c.CobraPort = freePort(t) }},
		{"ws", func(c *config.Server) { c.WS = true; c.Port = freePort(t) }},
	} {
		t.Run(tc.proto, func(t *testing.T) {
			w := newWorld(t, tc.mutate)
			dst := echo(t)
			tun := w.join("phone", tc.proto)
			if err := roundTrip(t, tun, dst); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, r := range w.eng.Records() {
				if r.Dst == dst.String() && r.App.Device == "phone" && r.Via == "direct" {
					found = true
				}
			}
			if !found {
				t.Errorf("no record of phone's connection to %s: %+v", dst, w.eng.Records())
			}
			st := w.srv.Status()
			if !st.Running || len(st.Sessions) != 1 || st.Sessions[0].Device != "phone" {
				t.Errorf("status %+v, want one session of phone", st)
			}
		})
	}
}

// Every listening socket goes through Control (so it stays outside the
// computer's own capture).
func TestEverySocketIsControlled(t *testing.T) {
	w := newWorld(t, func(c *config.Server) { c.CobraPort = freePort(t); c.WS = true })
	w.mu.Lock()
	defer w.mu.Unlock()
	got := strings.Join(w.controls, ", ")
	// Each protocol by its port, whether or not the machine has IPv6
	// (a host-less address is one dual-stack socket, seen as udp6/tcp6,
	// where it has).
	has := func(proto string, port int) bool {
		for _, c := range w.controls {
			network, address, _ := strings.Cut(c, " ")
			if strings.HasPrefix(network, proto) && strings.HasSuffix(address, ":"+strconv.Itoa(port)) {
				return true
			}
		}
		return false
	}
	for _, want := range []struct {
		name, proto string
		port        int
	}{
		{"Viper", "udp", w.conf.Port},
		{"Mamba", "udp", w.conf.MambaPort},
		{"Cobra", "tcp", w.conf.CobraPort},
		{"Boa", "tcp", w.conf.Port},
	} {
		if !has(want.proto, want.port) {
			t.Errorf("Control did not see %s (%s port %d); it saw %q", want.name, want.proto, want.port, got)
		}
	}
}

// A policy with a device: rule takes that device's connections, and no
// other device's.
func TestDeviceRuleSelectsDevice(t *testing.T) {
	w := newWorld(t, nil)
	dst := echo(t)
	phone := w.join("phone", "mamba")
	tablet := w.join("tablet", "mamba")
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, Name: "No phone", Enabled: true, Action: config.ActionBlock, Apps: []string{"device:phone"}, CIDRs: []string{dst.Addr().String() + "/32"}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	w.eng.Set(decideNew(cfg), nil)
	if err := roundTrip(t, phone, dst); err == nil {
		t.Error("phone reached the host its policy blocks")
	}
	if err := roundTrip(t, tablet, dst); err != nil {
		t.Errorf("tablet: %v", err)
	}
}

// Devices cannot reach this computer's loopback, other devices or the
// server's own address (except for lookups).
func TestDeviceCannotReachWhatOnlyThisComputerMay(t *testing.T) {
	w := newWorld(t, nil)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	reached := make(chan struct{}, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			reached <- struct{}{}
			c.Close()
		}
	}()
	phone := w.join("phone", "mamba")
	w.join("tablet", "mamba")
	gw, _ := gateway(w.conf)
	targets := []string{
		l.Addr().String(),
		netip.AddrPortFrom(gw.Addr(), 80).String(),
		w.conf.Devices[1].Address + ":80",
		"198.18.0.2:53",
	}
	for _, dst := range targets {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, err := phone.DialContext(ctx, "tcp", dst)
		cancel()
		if err == nil {
			c.Close()
			t.Errorf("phone connected to %s", dst)
		}
	}
	select {
	case <-reached:
		t.Error("phone reached this computer's loopback")
	default:
	}
}

func TestDest(t *testing.T) {
	w := newWorld(t, nil)
	w.conf.Devices = []config.ServerDevice{{Name: "phone", Pin: testPin(t)}}
	if _, err := Fill(w.conf); err != nil {
		t.Fatal(err)
	}
	if err := w.srv.Apply(w.conf); err != nil {
		t.Fatal(err)
	}
	phone := netip.AddrPortFrom(netip.MustParseAddr(w.conf.Devices[0].Address), 5555)
	resolver := netip.MustParseAddrPort("192.168.1.1:53")
	w.srv.o.Resolver = func() (netip.AddrPort, bool) { return resolver, true }
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(192, 168, 1, 50), Mask: net.CIDRMask(24, 32)}}, nil
	}
	w.srv.NetworkChanged()
	for _, tc := range []struct {
		src, dst string
		want     string // "" refused
	}{
		{phone.String(), "93.184.216.34:443", "93.184.216.34:443"},
		{phone.String(), "192.168.1.20:445", "192.168.1.20:445"},
		{phone.String(), "10.98.0.1:53", resolver.String()},
		{phone.String(), "10.98.0.1:22", ""},
		{phone.String(), "10.98.0.3:80", ""},
		{phone.String(), "127.0.0.1:8080", ""},
		{phone.String(), "[::1]:8080", ""},
		{phone.String(), "[::ffff:127.0.0.1]:8080", ""},
		{phone.String(), "0.0.0.0:80", ""},
		{phone.String(), "224.0.0.251:5353", ""},
		{phone.String(), "255.255.255.255:67", ""},
		{phone.String(), "169.254.169.254:80", ""},
		{phone.String(), "[fe80::1]:80", ""},
		{phone.String(), "198.18.0.2:53", ""},
		{phone.String(), "192.168.1.50:22", ""}, // this computer's own address
		{"10.98.0.77:5555", "93.184.216.34:443", ""},
	} {
		got, ok := w.srv.dest(netip.MustParseAddrPort(tc.src), netip.MustParseAddrPort(tc.dst))
		if tc.want == "" && ok {
			t.Errorf("%s -> %s allowed (to %s), want refused", tc.src, tc.dst, got)
		}
		if tc.want != "" && (!ok || got.String() != tc.want) {
			t.Errorf("%s -> %s = %s %v, want %s", tc.src, tc.dst, got, ok, tc.want)
		}
	}
}

// lateSession is a session whose handshake ends only now.
type lateSession struct {
	tunnel.Session
	closed atomic.Bool
}

func (l *lateSession) Close() error                   { l.closed.Store(true); return nil }
func (l *lateSession) Peer() string                   { return "late" }
func (l *lateSession) Transport() string              { return "ws" }
func (l *lateSession) Underlay() netip.Addr           { return netip.Addr{} }
func (l *lateSession) Params() tunnel.Params          { return tunnel.Params{} }
func (l *lateSession) ReadPacket([]byte) (int, error) { select {} }

// A session that comes up while the server stops ends with it, and is
// not among a later start's.
func TestSessionDuringStop(t *testing.T) {
	w := newWorld(t, nil)
	w.srv.mu.Lock()
	old := w.srv.ep
	w.srv.mu.Unlock()
	off := *w.conf
	off.On = false
	if err := w.srv.Apply(&off); err != nil {
		t.Fatal(err)
	}
	for _, again := range []bool{false, true} {
		if again {
			if err := w.srv.Apply(w.conf); err != nil {
				t.Fatal(err)
			}
		}
		ts, ended := &lateSession{}, make(chan error, 1)
		go func() { ended <- old.Serve(ts) }()
		select {
		case err := <-ended:
			if !errors.Is(err, tunnel.ErrClosed) || !ts.closed.Load() {
				t.Errorf("started again %v: %v, closed %v", again, err, ts.closed.Load())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("still served")
		}
		if st := w.srv.Status(); len(st.Sessions) != 0 {
			t.Errorf("started again %v: sessions %v", again, st.Sessions)
		}
	}
}
