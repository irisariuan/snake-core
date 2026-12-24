package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/wg"
)

type wgWorld struct {
	t        *testing.T
	eng      *engine.Engine
	srv      *WireGuard
	conf     config.WireGuard
	controls chan string
}

func newWGWorld(t *testing.T) *wgWorld {
	t.Helper()
	// As in newWorld: this machine's address stands in for another host.
	interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	t.Cleanup(func() { interfaceAddrs = net.InterfaceAddrs })
	w := &wgWorld{t: t, eng: engine.New(plat{}), controls: make(chan string, 100)}
	w.srv = NewWireGuard(Options{
		Handler: w.eng,
		Control: func(network, address string, _ syscall.RawConn) error {
			w.controls <- network + " " + address
			return nil
		},
		Resolver: func() (netip.AddrPort, bool) { return netip.AddrPort{}, false },
		Logf:     logf(t),
	})
	t.Cleanup(w.srv.Close)
	w.eng.SetDevices(w.srv.Device)
	w.conf = config.WireGuard{On: true, Port: freePort(t)}
	if changed, err := FillWireGuard(&w.conf); err != nil || !changed {
		t.Fatal(changed, err)
	}
	w.apply()
	return w
}

func (w *wgWorld) apply() {
	w.t.Helper()
	if err := (&config.Server{WireGuard: w.conf}).Validate(); err != nil {
		w.t.Fatal(err)
	}
	if err := w.srv.Apply(w.conf); err != nil {
		w.t.Fatal(err)
	}
}

// join adds a client and connects it with the configuration it gets.
func (w *wgWorld) join(name string) *wg.Tunnel {
	w.t.Helper()
	profile, err := AddWireGuardClient(&w.conf, name, "127.0.0.1")
	if err != nil {
		w.t.Fatal(err)
	}
	w.apply()
	tun, err := wg.Open(context.Background(), profile, wg.Options{Logf: logf(w.t)})
	if err != nil {
		w.t.Fatalf("%v in\n%s", err, profile)
	}
	w.t.Cleanup(tun.Close)
	return tun
}

func wgSay(tun *wg.Tunnel, dst string, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	c, err := tun.DialContext(ctx, "tcp", dst)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(limit))
	return say(c)
}

func say(c net.Conn) error {
	msg := strings.Repeat("snake server ", 1000)
	go io.WriteString(c, msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if string(got) != msg {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// A client reaches a host through the engine, which sees it as the
// connection's app; adding and removing others leaves it connected.
func TestWireGuardClients(t *testing.T) {
	w := newWGWorld(t)
	dst := echo(t)
	phone := w.join("phone")
	if err := wgSay(phone, dst.String(), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	named := false
	for _, r := range w.eng.Records() {
		named = named || r.Dst == dst.String() && r.App.Device == "phone" && r.Via == "direct"
	}
	if !named {
		t.Errorf("no record of phone's connection: %+v", w.eng.Records())
	}
	st := w.srv.Status()
	if !st.Running || st.Address != "10.97.0.1/24" || st.Port != w.conf.Port || len(st.Connected) != 1 ||
		st.Connected[0].Name != "phone" || st.Connected[0].Rx == 0 || !strings.HasPrefix(st.Connected[0].From, "127.0.0.1:") {
		t.Fatalf("status %+v", st)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open, err := phone.DialContext(ctx, "tcp", dst.String())
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	sockets := len(w.controls)
	tablet := w.join("tablet")
	if err := wgSay(tablet, dst.String(), 10*time.Second); err != nil {
		t.Fatalf("tablet: %v", err)
	}
	w.conf.Clients = w.conf.Clients[:1]
	w.apply()
	if err := wgSay(tablet, dst.String(), 2*time.Second); err == nil {
		t.Error("a removed client still connects")
	}
	if len(w.controls) != sockets {
		t.Error("the server was started again for a client")
	}
	// New sockets (another network): the session and its connections stay.
	if err := w.srv.Rebind(); err != nil {
		t.Fatal(err)
	}
	if len(w.controls) == sockets {
		t.Error("Rebind made no new sockets")
	}
	open.SetDeadline(time.Now().Add(20 * time.Second))
	if err := say(open); err != nil {
		t.Errorf("an open connection did not outlive the changes: %v", err)
	}

	// The freed address is not the next client's.
	if _, err := AddWireGuardClient(&w.conf, "new", "127.0.0.1"); err != nil || w.conf.Clients[1].Address != "10.97.0.4" {
		t.Errorf("after 10.97.0.3 was freed: %v %+v", err, w.conf.Clients)
	}
	w.conf.On = false
	w.apply()
	if _, ok := w.srv.Device(netip.MustParseAddr("10.97.0.2")); ok || w.srv.Status().Running {
		t.Error("still running after it was switched off")
	}
}

// Clients reach no more than the snakey server's devices do, and their
// IPv6 is refused at once.
func TestWireGuardReach(t *testing.T) {
	w := newWGWorld(t)
	phone := w.join("phone")
	w.join("tablet")
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	// Packets for loopback are dropped by the stack; the rest is refused.
	for _, dst := range []string{l.Addr().String(), "10.97.0.1:80", "10.97.0.3:80", "198.18.0.2:53", "[2001:db8::1]:443"} {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		c, err := phone.DialContext(ctx, "tcp", dst)
		cancel()
		if err == nil {
			c.Close()
			t.Errorf("connected to %s", dst)
		} else if time.Since(start) > 5*time.Second && dst != l.Addr().String() {
			t.Errorf("%s: no refusal, only a timeout", dst)
		}
	}
	for src, want := range map[string]bool{"10.97.0.2:1": true, "10.97.0.9:1": false, "[fd53:6e61:6b66::a61:2]:1": false} {
		if _, ok := (wgHandler{w.srv}).dest(netip.MustParseAddrPort(src), netip.MustParseAddrPort("93.184.216.34:443")); ok != want {
			t.Errorf("from %s: allowed %v", src, ok)
		}
	}
}

// A server whose port is taken says so and starts once it is free.
func TestWireGuardPortTaken(t *testing.T) {
	w := newWGWorld(t)
	c, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	conf := w.conf
	conf.Port = c.LocalAddr().(*net.UDPAddr).Port
	err = w.srv.Apply(conf)
	if err == nil {
		t.Error("started without its IPv4 port")
	}
	if st := w.srv.Status(); st.Running || st.Error == "" {
		t.Errorf("status %+v", st)
	}
	c.Close()
	w.srv.recheck()
	if st := w.srv.Status(); !st.Running || st.Error != "" {
		t.Errorf("status after the port was free %+v", st)
	}
	// This computer joined the clients' network: stopped until it left.
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(10, 97, 0, 50), Mask: net.CIDRMask(24, 32)}}, nil
	}
	w.srv.recheck()
	if st := w.srv.Status(); st.Running || st.Error == "" {
		t.Errorf("status on the clients' network %+v", st)
	}
	interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	w.srv.recheck()
	if st := w.srv.Status(); !st.Running {
		t.Errorf("status after leaving it %+v", st)
	}
}

// Without IPv6 the server runs on IPv4, and keeps its port when it gets
// new sockets.
func TestWireGuardRebindWithoutIPv6(t *testing.T) {
	w := newWGWorld(t)
	w.srv.halt(nil)
	w.srv.o.Control = func(network, _ string, _ syscall.RawConn) error {
		if network == "udp6" {
			return syscall.EAFNOSUPPORT
		}
		return nil
	}
	w.srv.recheck()
	for range 2 {
		if err := w.srv.Rebind(); err != nil {
			t.Fatal(err)
		}
		c, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", w.conf.Port))
		if err == nil {
			c.Close()
			t.Fatal("the server left its port")
		}
	}
}

func TestWireGuardAddresses(t *testing.T) {
	c := config.WireGuard{Network: "10.0.0.0/29"}
	FillWireGuard(&c)
	add := func() string {
		if _, err := AddWireGuardClient(&c, "x", "h"); err != nil {
			return ""
		}
		return c.Clients[len(c.Clients)-1].Address
	}
	for _, want := range []string{"10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", ""} {
		if got := add(); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	c.Clients = c.Clients[2:]
	if got := add(); got != "10.0.0.2" {
		t.Fatalf("wrapped to %q", got)
	}
	c.Clients, c.Network = nil, "10.1.0.0/24"
	if got := add(); got != "10.1.0.2" {
		t.Fatalf("another network: %q", got)
	}
	c.PrivateKey = "no key"
	if _, err := FillWireGuard(&c); err == nil {
		t.Fatal("a bad key was accepted")
	}
}

func TestWireGuardProfile(t *testing.T) {
	c := config.WireGuard{}
	FillWireGuard(&c)
	for _, host := range []string{"", "a b", "x\nPostUp = rm", "host:51820", "-h"} {
		if _, err := AddWireGuardClient(&c, "x", host); err == nil {
			t.Errorf("host %q accepted", host)
		}
	}
	p, err := AddWireGuardClient(&c, "x", "2001:db8::5")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Endpoint = [2001:db8::5]:51820\n", "Address = 10.97.0.2/32, fd53:6e61:6b66::a61:2/128\n", "AllowedIPs = 0.0.0.0/0, ::/0\n", "DNS = 10.97.0.1\n"} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q in\n%s", want, p)
		}
	}
	if strings.Contains(p, c.PrivateKey) {
		t.Error("the profile holds the server's key")
	}
}
