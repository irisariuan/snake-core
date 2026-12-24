package snakeyserve

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not in time: " + what)
		}
	}
}

// dial connects a device. What it is told (its parameters) is read with
// Params, which follows updates while packets are read.
func dial(t *testing.T, c *snakeyconf.Conf) (tunnel.Session, error) {
	t.Helper()
	d, targets, err := c.Dialer()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ts, err := transport.Dial(ctx, targets, d, 5*time.Second)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { ts.Close() })
	return ts, nil
}

// closed reads the session until it ends.
func closed(ts tunnel.Session) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 2000)
		for {
			if _, err := ts.ReadPacket(b); err != nil {
				return
			}
		}
	}()
	return done
}

func ended(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("still connected: " + what)
	}
}

// Connected devices hear of a new invite, also before the server restarts
// with other ports, and start again after a new Mamba key and at the end.
func TestConnectedDevices(t *testing.T) {
	var devs []*idle
	s := New(Options{Open: opens(&devs)})
	defer s.Close()
	c := boa(t)
	first, err := c.Invite("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	phone, err := snakeyconf.Import(first, "phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Devices[0].Pin = phone.Pin
	if _, err := s.Apply(c, first); err != nil {
		t.Fatal(err)
	}
	ts, err := dial(t, phone)
	if err != nil {
		t.Fatal(err)
	}
	done := closed(ts)
	// Once a packet of the device is through, the server also has the
	// message before it: that the device takes changes in its session.
	ping := make([]byte, 20)
	ping[0], ping[3], ping[8], ping[9] = 0x45, 20, 64, 59
	copy(ping[12:], c.Devices[0].Address.AsSlice())
	copy(ping[16:], c.Address.Addr().AsSlice())
	arrives := func() {
		t.Helper()
		n := devs[len(devs)-1].got.Load()
		if _, err := ts.WritePacket(ping); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "a packet of the device", func() bool { return devs[len(devs)-1].got.Load() > n })
	}
	arrives()
	told := func(what, line string) {
		t.Helper()
		waitFor(t, what, func() bool { return ts.Params().Invite == line })
	}
	told("the first invite", first)
	if st := s.Status(); len(st.Sessions) != 1 || st.Sessions[0].Device != "phone" || st.Sessions[0].Transport != "ws" {
		t.Fatalf("%+v", st.Sessions)
	}
	if b, _ := json.Marshal(s.Status()); strings.Contains(string(b), "PRIVATE") || strings.Contains(string(b), c.KnockKey) {
		t.Error("the status shows the server's keys")
	}
	if started, err := s.Apply(c, "renamed"); started || err != nil {
		t.Fatal(started, err)
	}
	told("another name of the server", "renamed")

	// A new Mamba key of the device: it connects again.
	c.Devices[0].MambaKey, _ = NewMambaKey()
	if started, err := s.Apply(c, "renamed"); started || err != nil {
		t.Fatal(started, err)
	}
	ended(t, "with another Mamba key", done)

	if ts, err = dial(t, phone); err != nil {
		t.Fatal(err)
	}
	done = closed(ts)
	arrives()
	next := *c
	next.Port = boa(t).Port
	second, _ := next.Invite("127.0.0.1")
	if started, err := s.Apply(&next, second); !started || err != nil {
		t.Fatal(started, err)
	}
	ended(t, "with the server before the restart", done)
	if got := ts.Params().Invite; got != second {
		t.Errorf("it was not told where the server is now: %q", got)
	}
	if _, err := phone.ApplyInvite(second); err != nil {
		t.Fatal(err)
	}
	if ts, err = dial(t, phone); err != nil {
		t.Fatal(err)
	}
	done = closed(ts)
	s.Apply(nil, "")
	ended(t, "with a server that is off", done)
}

// httpFrom is a client whose requests come from this address.
func httpFrom(a string) *http.Client {
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(a)}}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}}
}

// Devices that may give passes: a guest connects, is not told the invite,
// and is out once its host may not give passes any more.
func TestPasses(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs 127.0.77.1 to be this device")
	}
	var devs []*idle
	s := New(Options{Open: opens(&devs), Passes: &Passes{Name: "home", Kind: "router"}})
	defer s.Close()
	c := boa(t)
	c.Address = netip.MustParsePrefix("127.0.77.1/24")
	_, _, pin, _ := NewIdentity("tv")
	c.Devices[0].Address, c.Devices[0].MayIssue = netip.MustParseAddr("127.0.77.2"), true
	c.Devices = append(c.Devices, Device{Name: "tv", Pin: pin, Address: netip.MustParseAddr("127.0.77.3")})
	line, _ := c.Invite("127.0.0.1")
	if _, err := s.Apply(c, line); err != nil {
		t.Fatal(err)
	}
	guest, err := snakeyconf.Import(line, "guest", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dial(t, guest); err == nil {
		t.Fatal("a stranger got in")
	}
	issue := func(from string) (pass.Issued, error) {
		return (&pass.Client{Gateway: c.Address.Addr(), HTTP: httpFrom(from)}).Issue(context.Background(), pass.Request{Name: "guest", Pin: guest.Pin})
	}
	for _, from := range []string{"127.0.77.3", "127.0.77.9"} {
		if _, err := issue(from); err == nil {
			t.Error(from + " gave a pass")
		}
	}
	if _, err := issue("127.0.77.2"); err != nil {
		t.Fatal(err)
	}
	// Nor for a key that a device has.
	if _, err := s.book.Issue(auth.Device{Name: "phone"}, tunnel.Params{}, pass.Request{Name: "x", Pin: c.Devices[1].Pin}); err == nil {
		t.Error("a pass with the key of a device")
	}
	ts, err := dial(t, guest)
	if err != nil {
		t.Fatal(err)
	}
	done := closed(ts)
	if p := ts.Params(); p.Invite != "" || len(p.Addresses) != 1 || slices.ContainsFunc(c.Devices, func(d Device) bool { return d.Address == p.Addresses[0].Addr() }) {
		t.Errorf("the guest has %+v", p)
	}
	if g := s.Passes(); len(g) != 1 || g[0].Issuer != "phone" {
		t.Errorf("%+v", g)
	}
	c.Devices[0].MayIssue = false
	if started, err := s.Apply(c, line); started || err != nil {
		t.Fatal(started, err)
	}
	ended(t, "the guest of a device without the right", done)
	if g := s.Passes(); len(g) != 0 {
		t.Errorf("%+v", g)
	}
	if err := s.Restart(); err != nil { // the pass service's port is free again
		t.Error(err)
	}
}

// A server that cannot start leaves none of its ports taken.
func TestFailedStart(t *testing.T) {
	var devs []*idle
	s := New(Options{Open: opens(&devs)})
	defer s.Close()
	c := boa(t)
	c.MambaKey, _ = NewMambaKey()
	free := boa(t).Port
	c.CobraPort = free
	l, err := net.Listen("tcp", ":"+strconv.Itoa(c.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := s.Apply(c, ""); err == nil || !strings.Contains(err.Error(), "(Boa)") {
		t.Fatal(err)
	}
	c.WS, c.Port = false, 0 // Cobra alone, on the same port
	if _, err := s.Apply(c, ""); err != nil {
		t.Error(err)
	}
}
