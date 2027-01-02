package engine

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"golang.org/x/net/dns/dnsmessage"
)

// A device's lookups may not change how this computer's own connections
// are matched (a device can ask any resolver it likes).
func TestDeviceNamesStayWithDevices(t *testing.T) {
	e := &Engine{names: newNames(10), devNames: map[string]*names{}}
	a := netip.MustParseAddr("203.0.113.7")
	e.names.add(a, []string{"bank.example"}, time.Hour)
	e.deviceNames("phone").add(a, []string{"blocked.example"}, time.Hour)
	if got, _ := e.namesOf(config.App{Path: "/Applications/Safari.app"}, "tcp", netip.AddrPortFrom(a, 80)); len(got) != 1 || got[0] != "bank.example" {
		t.Fatalf("this computer sees %v", got)
	}
	if got, _ := e.namesOf(config.App{Device: "phone"}, "tcp", netip.AddrPortFrom(a, 80)); len(got) != 1 || got[0] != "blocked.example" {
		t.Fatalf("a device sees %v", got)
	}
	if got, _ := e.namesOf(config.App{Device: "tablet"}, "tcp", netip.AddrPortFrom(a, 80)); len(got) != 1 || got[0] != "bank.example" {
		t.Fatalf("another device sees %v: one device's lookups must not change another's names", got)
	}
	b := netip.MustParseAddr("203.0.113.8")
	e.names.add(b, []string{"news.example"}, time.Hour)
	if got, _ := e.namesOf(config.App{Device: "phone"}, "tcp", netip.AddrPortFrom(b, 80)); len(got) != 1 || got[0] != "news.example" {
		t.Fatalf("a device falls back to this computer's names, got %v", got)
	}
}

// Devices that are gone leave nothing behind: in gateway mode one without a
// name goes by its address, and that changes.
func TestDevicesOfThePastGo(t *testing.T) {
	e := &Engine{names: newNames(10), devNames: map[string]*names{}}
	old := time.Now().Add(-time.Hour)
	for _, d := range []string{"gone", "quiet", "new"} {
		e.deviceNames(d).given = old
	}
	e.deviceNames("quiet").add(netip.MustParseAddr("203.0.113.7"), []string{"a.example"}, time.Hour)
	e.devNames["quiet"].given = old
	e.deviceNames("new") // a lookup is on its way
	e.devSwept = old
	e.deviceNames("next")
	if len(e.devNames) != 3 || e.devNames["gone"] != nil {
		t.Errorf("%v", e.devNames)
	}
}

// Gateway mode: connections from a stranger (far away, forwarded) are
// refused before anything else; a device never counts as one.
func TestStrangersAreRefused(t *testing.T) {
	r := newRig(t, nil)
	e := r.e
	stranger := netip.MustParseAddr("203.0.113.99")
	e.SetStrangers(func(a netip.Addr) bool { return a == stranger })
	refused := false
	e.TCP(netip.AddrPortFrom(stranger, 40000), netip.MustParseAddrPort("198.51.100.20:443"),
		func() (net.Conn, error) { t.Fatal("a stranger's connection was taken"); return nil, nil },
		func() { refused = true })
	if !refused {
		t.Fatal("a stranger's connection was not refused")
	}
	e.SetDevices(func(a netip.Addr) (string, bool) { return "far", a == stranger })
	if app, ok := e.who("tcp", netip.AddrPortFrom(stranger, 1), netip.MustParseAddrPort("198.51.100.20:443")); !ok || app.Device != "far" {
		t.Fatal("a device is never a stranger")
	}
	e.SetDevices(nil)
	e.SetStrangers(nil)
	if _, ok := e.who("tcp", netip.AddrPortFrom(stranger, 1), netip.MustParseAddrPort("198.51.100.20:443")); !ok {
		t.Fatal("no test: nobody is a stranger")
	}
}

// A device's connection to a VPN server's client is refused, over TCP
// and UDP, whatever the policies say; one of this computer's own is not.
func TestDevicesDoNotReachClients(t *testing.T) {
	r := newRig(t, nil)
	e := r.e
	phone, client := netip.MustParseAddr("10.98.0.2"), netip.MustParseAddr("10.99.0.2")
	e.SetDevices(func(a netip.Addr) (string, bool) { return "phone", a == phone })
	e.SetClients(func(a netip.Addr) bool { return a == client })
	from, to := netip.AddrPortFrom(phone, 40000), netip.AddrPortFrom(client, 22)
	refused := false
	e.TCP(from, to, func() (net.Conn, error) { t.Fatal("the connection was taken"); return nil, nil }, func() { refused = true })
	if !refused {
		t.Fatal("TCP to another server's client was not refused")
	}
	for _, network := range []string{"tcp", "udp"} {
		if _, ok := e.who(network, from, to); ok {
			t.Fatalf("%s to another server's client was let through", network)
		}
		if _, ok := e.who(network, from, netip.MustParseAddrPort("198.51.100.20:443")); !ok {
			t.Fatalf("%s elsewhere was refused", network)
		}
		if _, ok := e.who(network, netip.MustParseAddrPort("198.18.0.1:40000"), to); !ok {
			t.Fatalf("%s from this computer was refused", network)
		}
	}
	e.SetClients(nil)
	if _, ok := e.who("tcp", from, to); !ok {
		t.Fatal("refused without any clients")
	}
}

// A server switched on while a device's connection to one of its
// clients is being opened: the connection is refused all the same.
func TestClientsNamedDuringDial(t *testing.T) {
	r := newRig(t, nil)
	e := r.e
	phone, client := netip.MustParseAddr("10.98.0.2"), netip.MustParseAddr("10.99.0.2")
	from, to := netip.AddrPortFrom(phone, 40000), netip.AddrPortFrom(client, 22)
	e.SetDevices(func(a netip.Addr) (string, bool) { return "phone", a == phone })
	dialled := 0
	r.w.onDial = func() {
		dialled++
		e.SetClients(func(a netip.Addr) bool { return a == client })
	}
	refused := false
	e.TCP(from, to, func() (net.Conn, error) { t.Fatal("the connection was taken"); return nil, nil }, func() { refused = true })
	if !refused || dialled != 1 {
		t.Fatalf("TCP: refused %v after %d dials", refused, dialled)
	}
	e.SetClients(nil)
	in, app := net.Pipe()
	defer app.Close()
	done := make(chan struct{})
	go func() { e.UDP(from, to, in); close(done) }()
	app.SetDeadline(time.Now().Add(5 * time.Second))
	go app.Write([]byte("hi"))
	if n, err := app.Read(make([]byte, 100)); err == nil {
		t.Fatalf("UDP: %d bytes of an answer came back", n)
	}
	<-done
	if dialled != 2 {
		t.Fatalf("UDP: %d dials", dialled)
	}
}

// The same for a UDP flow and for lookups that were going on before.
func TestClientsNamedDuringFlow(t *testing.T) {
	r := newRig(t, nil)
	e := r.e
	phone, client := netip.MustParseAddr("10.98.0.2"), netip.MustParseAddr("10.99.0.2")
	e.SetDevices(func(a netip.Addr) (string, bool) { return "phone", a == phone })
	in, app := net.Pipe()
	defer app.Close()
	done := make(chan struct{})
	go func() {
		e.UDP(netip.AddrPortFrom(phone, 40000), netip.AddrPortFrom(client, 9), in)
		close(done)
	}()
	app.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 100)
	app.Write([]byte("hi"))
	if n, err := app.Read(b); err != nil || string(b[:n]) != "direct:hi" {
		t.Fatalf("no test: before, the answer is %q, %v", b[:n], err)
	}
	lookup := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7})
	lookup.StartQuestions()
	lookup.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("plain.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, _ := lookup.Finish()
	dev, server := config.App{Device: "phone"}, netip.AddrPortFrom(client, 53)
	if e.resolve(dev, server, "udp", q) == nil {
		t.Fatal("no test: before, the lookup is not answered")
	}
	e.SetClients(func(a netip.Addr) bool { return a == client })
	app.Write([]byte("again"))
	if n, err := app.Read(b); err == nil {
		t.Fatalf("an answer still came: %q", b[:n])
	}
	<-done
	if e.resolve(dev, server, "udp", q) != nil {
		t.Fatal("a lookup still reached the client")
	}
	if e.resolve(config.App{Path: "/bin/dig"}, server, "udp", q) == nil {
		t.Fatal("this computer's own lookup was refused")
	}
}
