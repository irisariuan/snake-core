package snakeyserve

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
)

// idle is a device with no packets.
type idle struct {
	done chan struct{}
	once sync.Once
	got  atomic.Int32 // packets from devices
}

func (d *idle) Read([]byte) (int, error)    { <-d.done; return 0, tunnel.ErrClosed }
func (d *idle) Write(p []byte) (int, error) { d.got.Add(1); return len(p), nil }
func (d *idle) Close() error                { d.once.Do(func() { close(d.done) }); return nil }

// boa is a server with only Boa on, on a free port, and one device.
func boa(t *testing.T) *Conf {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c := &Conf{Port: l.Addr().(*net.TCPAddr).Port, NoViper: true, WS: true, Address: netip.MustParsePrefix("10.99.0.1/24")}
	c.Cert, c.Key, _, _ = NewIdentity("server")
	c.KnockKey, _ = NewKnockKey()
	c.WSPath, _ = NewWSPath()
	_, _, pin, _ := NewIdentity("phone")
	c.Devices = []Device{{Name: "phone", Pin: pin, Address: netip.MustParseAddr("10.99.0.2")}}
	return c
}

func opens(devs *[]*idle) func(*Conf, int) (tunnel.Device, error) {
	return func(*Conf, int) (tunnel.Device, error) {
		d := &idle{done: make(chan struct{})}
		*devs = append(*devs, d)
		return d, nil
	}
}

func (d *idle) closed() bool {
	select {
	case <-d.done:
		return true
	default:
		return false
	}
}

func TestLifecycle(t *testing.T) {
	var devs []*idle
	var not error
	s := New(Options{Open: opens(&devs), Ready: func(*Conf) error { return not }})
	defer s.Close()
	c := boa(t)
	phone := c.Devices[0].Address
	if started, err := s.Apply(c, "one"); err != nil || !started {
		t.Fatal(started, err)
	}
	if n, ok := s.Device(phone); !ok || n != "phone" {
		t.Errorf("the device is called %q", n)
	}
	// Neither the same again, nor another invite, nor another device
	// restarts it.
	more := *c
	_, _, pin, _ := NewIdentity("tv")
	more.Devices = append([]Device{{Name: "tv", Pin: pin, Address: netip.MustParseAddr("10.99.0.3")}}, c.Devices...)
	for _, c := range []*Conf{c, &more} {
		if started, err := s.Apply(c, "two"); err != nil || started {
			t.Fatal(started, err)
		}
	}
	if st := s.Status(); !st.Running || st.Invite != "two" || len(st.Conf.Devices) != 2 || len(devs) != 1 {
		t.Errorf("%+v, %d started", st, len(devs))
	}
	// A device list that cannot be: the server keeps the one it has.
	bad := more
	bad.Devices = append([]Device{more.Devices[0]}, more.Devices...)
	if _, err := s.Apply(&bad, "two"); err == nil {
		t.Error("the same device twice was accepted")
	}
	if _, ok := s.Device(phone); !ok || !s.Status().Running || s.Status().Error == "" {
		t.Errorf("after a bad change: %+v", s.Status())
	}
	if started, err := s.Apply(&more, "two"); err != nil || started || s.Status().Error != "" {
		t.Errorf("after taking it back: %v %v %+v", started, err, s.Status())
	}

	not = errors.New("not here")
	s.CheckReady()
	if st := s.Status(); st.Running || st.Error != "not here" || !devs[0].closed() {
		t.Errorf("it may not run: %+v", st)
	}
	if _, ok := s.Device(phone); ok {
		t.Error("a stopped server names a device")
	}
	not = nil
	s.CheckReady()
	if st := s.Status(); !st.Running || st.Error != "" || len(devs) != 2 {
		t.Errorf("it may run again: %+v", st)
	}
	if err := s.Restart(); err != nil || !devs[1].closed() || len(devs) != 3 {
		t.Error("not restarted:", err)
	}
	if _, err := s.Apply(nil, ""); err != nil || s.Status().Conf != nil || !devs[2].closed() {
		t.Error("not stopped:", err)
	}

	// A port in use: nothing is left open.
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c.Port = l.Addr().(*net.TCPAddr).Port
	if _, err := s.Apply(c, ""); err == nil || !strings.Contains(err.Error(), "(Boa)") || !devs[3].closed() || s.Status().Running {
		t.Error("a port in use:", err)
	}
	s.Close()
	if started, _ := s.Apply(boa(t), ""); started {
		t.Error("started after Close")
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
	var devs []*idle
	s := New(Options{Open: opens(&devs)})
	defer s.Close()
	c := boa(t)
	if _, err := s.Apply(c, ""); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	old := s.ep
	s.mu.Unlock()
	s.Apply(nil, "")
	for _, again := range []bool{false, true} {
		if again {
			if _, err := s.Apply(c, ""); err != nil {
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
		if st := s.Status(); len(st.Sessions) != 0 {
			t.Errorf("started again %v: sessions %v", again, st.Sessions)
		}
	}
}

// Without a host an invite offers Krait alone and says that there is more.
func TestInviteHost(t *testing.T) {
	c := boa(t)
	if _, err := c.Invite(""); !errors.Is(err, ErrNoHost) {
		t.Error("no host and no Krait:", err)
	}
	c.Krait, c.KraitMeet, c.CobraPort, c.NoViper = true, "https://meet.example", 7443, false
	c.MambaKey, _ = NewMambaKey()
	for host, want := range map[string]string{"": "krait", "home.example": "krait,cobra,quic,ws"} {
		line, err := c.Invite(host)
		if err != nil {
			t.Fatal(err)
		}
		inv, err := snakeyconf.ParseInvite(line)
		if err != nil {
			t.Fatal(err)
		}
		e := inv.Endpoints
		if got := strings.Join(e.Order, ","); got != want || e.Partial != (host == "") || (e.CobraAddr == "") != (host == "") || inv.KnockKey == "" || inv.MambaKey == "" {
			t.Errorf("host %q: %s, %+v", host, got, inv)
		}
	}
}
