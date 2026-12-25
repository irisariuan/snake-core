//go:build !windows

package flows

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// far stands for everything outside: each connection is answered with
// the way it came and its address, and then echoes. 198.51.100.0/24 is
// not captured (another VPN's network, say).
type far struct{}

func reach(via string, dst netip.AddrPort) net.Conn {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		fmt.Fprintf(b, "%s %s\n", via, dst)
		io.Copy(b, b)
	}()
	return a
}

func (far) DialDirect(_ context.Context, _ string, dst netip.AddrPort) (net.Conn, error) {
	return reach("direct", dst), nil
}
func (far) App(string, netip.AddrPort, netip.AddrPort) config.App { return config.App{} }
func (far) Captures(a netip.Addr) bool {
	return !netip.MustParsePrefix("198.51.100.0/24").Contains(a)
}

type vpn struct{}

func (vpn) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	return reach("vpn", netip.MustParseAddrPort(address)), nil
}
func (vpn) Has(netip.Addr) bool { return true }
func (vpn) DNS() []netip.Addr   { return nil }

type rig struct {
	t    *testing.T
	srv  *Server
	eng  *engine.Engine
	path string
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, path: filepath.Join(t.TempDir(), "f")}
	r.srv = NewServer(func(pid int) (config.App, bool) {
		a := config.App{PID: pid, Path: fmt.Sprintf("/bin/app%d", pid)}
		if pid == 77 {
			a.ParentPIDs = []int{os.Getpid()}
		}
		return a, pid != 99
	})
	r.srv.Logf = t.Logf
	ln, err := Listen(r.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go r.srv.Serve(ln)
	r.eng = engine.New(far{})
	r.eng.SetResolvers([]netip.Addr{netip.MustParseAddr("198.18.0.2")}, func() []netip.Addr { return nil })
	cfg := config.Default()
	on := true
	cfg.Tunnels = []config.Tunnel{{ID: "vpn", Name: "vpn", Type: config.TypeWireGuard, Enabled: true}}
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "vpn", Enabled: true, KillSwitch: &on, Tunnels: []string{"vpn"}, Domains: []string{"tunnel.example"}, CIDRs: []string{"203.0.113.0/24"}},
		{ID: 2, Name: "no", Enabled: true, Action: config.ActionBlock, Domains: []string{"blocked.example"}},
		{ID: 3, Name: "app", Enabled: true, KillSwitch: &on, Tunnels: []string{"vpn"}, Apps: []string{"/bin/app6"}},
	}
	r.eng.Set(decide.New(cfg, nil), map[string]engine.Tunnel{"vpn": vpn{}})
	return r
}

// ext is the extension's end of one stream.
type ext struct {
	t *testing.T
	*net.UnixConn
	r *bufio.Reader
}

func (r *rig) open(m message) *ext {
	r.t.Helper()
	c, err := net.Dial("unix", r.path)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if m.V == 0 {
		m.V = Version
	}
	b, _ := json.Marshal(m)
	c.Write(append(b, '\n'))
	return &ext{r.t, c.(*net.UnixConn), bufio.NewReader(c)}
}

func (e *ext) want(do string) {
	e.t.Helper()
	m, err := readLine(e.r)
	if err != nil || m.Do != do {
		e.t.Fatalf("got %q (%v), want %q", m.Do, err, do)
	}
}

// opened has the program's side answered and reads which way it went.
func (e *ext) opened() string {
	e.t.Helper()
	e.want("take")
	e.want("open")
	io.WriteString(e, "{\"do\":\"opened\"}\nhello\n") // in one write, as it may come
	via, _ := e.r.ReadString('\n')
	if got, err := e.r.ReadString('\n'); got != "hello\n" {
		e.t.Fatalf("%q %q %v", via, got, err)
	}
	return via
}

func (r *rig) none() {
	r.t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		r.srv.mu.Lock()
		n := len(r.srv.taken)
		r.srv.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(end) {
			r.t.Fatalf("%d connections still taken", n)
		}
	}
}

func TestPassed(t *testing.T) {
	r := newRig(t)
	ask := func(pid int, dst string) *ext { return r.open(message{PID: pid, Dst: dst}) }
	ask(6, "203.0.113.5:443").want("pass") // nothing is routed yet
	r.srv.Route(r.eng)
	ask(os.Getpid(), "203.0.113.5:443").want("pass")
	ask(77, "203.0.113.5:443").want("pass") // started by the helper
	ask(99, "203.0.113.5:443").want("pass") // not found: the interface asks its own way
	for _, dst := range []string{
		"127.0.0.1:443", "[fe80::1%en0]:443", "0.0.0.0:80", "[ff02::1]:80", "[2001:db8::1%en0]:443", // never captured
		"198.51.100.7:443",             // another way out
		"192.0.2.1:53", "198.18.0.2:1", // lookups, the capture's own address
		"nonsense",
	} {
		ask(6, dst).want("pass")
	}
	r.open(message{V: 2, PID: 6, Dst: "203.0.113.5:443"}).want("pass")
	r.srv.Route(nil)
	ask(6, "203.0.113.5:443").want("pass")
	r.none()
	if recs := r.eng.Records(); len(recs) != 0 {
		t.Fatalf("%+v", recs)
	}
}

func TestTaken(t *testing.T) {
	r := newRig(t)
	r.srv.Route(r.eng)
	for _, f := range []struct {
		pid       int
		host, dst string
		via       string
	}{
		{5, "Tunnel.example.", "192.0.2.1:443", "vpn"},
		// The same address by another name is another site.
		{5, "other.example", "192.0.2.1:443", "direct"},
		{5, "192.0.2.1", "192.0.2.1:443", "direct"},
		{5, "", "203.0.113.5:443", "vpn"},
		{5, "", "[::ffff:203.0.113.5]:443", "vpn"},
		{6, "", "192.0.2.7:443", "vpn"},
	} {
		c := r.open(message{PID: f.pid, Host: f.host, Dst: f.dst})
		if via := c.opened(); via[:len(f.via)] != f.via {
			t.Errorf("%+v went %s", f, via)
		}
		c.CloseWrite()
		if rest, err := io.ReadAll(c.r); err != nil || len(rest) != 0 {
			t.Fatalf("%q %v", rest, err)
		}
	}
	c := r.open(message{PID: 5, Host: "blocked.example", Dst: "192.0.2.3:443"})
	c.want("take")
	c.want("refuse")
	r.none()
	recs := r.eng.Records()
	if len(recs) != 7 || recs[0].Name != "tunnel.example" || recs[1].Name != "other.example" || recs[2].Name != "" || recs[5].App.PID != 6 || recs[6].Via != "block" {
		t.Fatalf("records %+v", recs)
	}
	if n := r.eng.Stats().Extension; n != 7 {
		t.Fatalf("%d counted", n)
	}
}

// TestGaveUp: the program closed while the way out was being opened.
func TestGaveUp(t *testing.T) {
	r := newRig(t)
	r.srv.Route(r.eng)
	c := r.open(message{PID: 5, Dst: "203.0.113.5:443"})
	c.want("take")
	c.want("open")
	c.Close()
	r.none()
	if recs := r.eng.Records(); len(recs) != 1 || !recs[0].Abandoned {
		t.Fatalf("%+v", recs)
	}
}

// TestRouteEndsOld: connections do not outlive the engine they are on.
func TestRouteEndsOld(t *testing.T) {
	r := newRig(t)
	r.srv.Route(r.eng)
	c := r.open(message{PID: 5, Dst: "203.0.113.5:443"})
	c.opened()
	r.srv.Route(nil)
	if _, err := c.r.ReadByte(); err == nil {
		t.Fatal("still open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("still open")
	}
}

// TestFull: beyond takenMax the virtual interface takes them.
func TestFull(t *testing.T) {
	r := newRig(t)
	r.srv.Route(r.eng)
	r.srv.mu.Lock()
	for range takenMax {
		a, _ := net.Pipe()
		r.srv.taken[a] = struct{}{}
	}
	r.srv.mu.Unlock()
	r.open(message{PID: 5, Dst: "203.0.113.5:443"}).want("pass")
}

func TestSocketIsPrivate(t *testing.T) {
	r := newRig(t)
	fi, err := os.Stat(r.path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi.Mode(), err)
	}
}
