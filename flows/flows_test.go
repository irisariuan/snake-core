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

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/engine"
)

// far stands for everything outside: each connection is answered with
// the way it came and its address, and then echoes.
type far struct{ srv *Server }

func reach(via, network string, dst netip.AddrPort) net.Conn {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		if network == "tcp" {
			fmt.Fprintf(b, "%s %s\n", via, dst)
			io.Copy(b, b)
			return
		}
		buf := make([]byte, 2048)
		for {
			n, err := b.Read(buf)
			if err != nil {
				return
			}
			fmt.Fprintf(b, "%s %s %s", via, dst, buf[:n])
		}
	}()
	return a
}

func (f far) DialDirect(_ context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	return reach("direct", network, dst), nil
}
func (f far) App(_ string, src, _ netip.AddrPort) config.App { return f.srv.App(src) }

type vpn struct{}

func (vpn) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	return reach("vpn", network, netip.MustParseAddrPort(address)), nil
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
	r.srv = NewServer(func(pid int) config.App {
		a := config.App{PID: pid, Path: fmt.Sprintf("/bin/app%d", pid)}
		if pid == 77 {
			a.ParentPIDs = []int{os.Getpid()}
		}
		return a
	})
	r.srv.Logf = t.Logf
	ln, err := Listen(r.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go r.srv.Serve(ln)
	r.eng = engine.New(far{r.srv})
	cfg := config.Default()
	on := true
	cfg.Tunnels = []config.Tunnel{{ID: "vpn", Name: "vpn", Type: config.TypeWireGuard, Enabled: true}}
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "vpn", Enabled: true, KillSwitch: &on, Tunnels: []string{"vpn"}, Domains: []string{"tunnel.example"}, CIDRs: []string{"203.0.113.0/24"}},
		{ID: 2, Name: "no", Enabled: true, Action: config.ActionBlock, Domains: []string{"blocked.example"}},
		{ID: 3, Name: "app", Enabled: true, KillSwitch: &on, Tunnels: []string{"vpn"}, Apps: []string{"id:com.example.whole"}},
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

func TestTCP(t *testing.T) {
	r := newRig(t)
	ask := func(pid int, id, host, dst string) *ext {
		return r.open(message{Kind: "tcp", PID: pid, ID: id, Host: host, Dst: dst})
	}
	// Before Route, everything is left to the system.
	ask(5, "", "tunnel.example", "192.0.2.1:443").want("pass")
	r.srv.Route(r.eng)
	ask(5, "", "other.example", "192.0.2.9:443").want("pass")
	// The helper's own, what it started, and this computer's.
	ask(os.Getpid(), "", "", "203.0.113.5:443").want("pass")
	ask(77, "", "", "203.0.113.5:443").want("pass")
	ask(5, "com.example.whole", "", "127.0.0.1:443").want("pass")
	ask(5, "com.example.whole", "", "[fe80::1%en0]:443").want("pass")

	for _, c := range []*ext{
		ask(5, "", "Tunnel.example.", "192.0.2.1:443"),
		ask(5, "", "", "203.0.113.5:443"),
		ask(5, "com.example.whole", "", "192.0.2.7:443"),
	} {
		c.want("take")
		c.want("open")
		io.WriteString(c, "{\"do\":\"opened\"}\nhello\n") // in one write, as it may come
		via, _ := c.r.ReadString('\n')
		got, _ := c.r.ReadString('\n')
		if via[:4] != "vpn " || got != "hello\n" {
			t.Fatalf("%q %q", via, got)
		}
		c.CloseWrite()
		if rest, err := io.ReadAll(c.r); err != nil || len(rest) != 0 {
			t.Fatalf("%q %v", rest, err)
		}
	}

	c := ask(5, "", "blocked.example", "192.0.2.3:443")
	c.want("take")
	c.want("refuse")

	recs := r.eng.Records()
	if len(recs) != 5 || recs[0].Via != "direct" || recs[0].Name != "other.example" || recs[3].App.ID != "com.example.whole" || recs[4].Via != "block" {
		t.Fatalf("records %+v", recs)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		r.srv.mu.Lock()
		n := len(r.srv.apps)
		r.srv.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%d flows still named", n)
		}
	}
}

// TestGaveUp: the program closed while the way out was being opened.
func TestGaveUp(t *testing.T) {
	r := newRig(t)
	r.srv.Route(r.eng)
	c := r.open(message{Kind: "tcp", PID: 5, Dst: "203.0.113.5:443"})
	c.want("take")
	c.want("open")
	c.Close()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if recs := r.eng.Records(); len(recs) == 1 {
			if !recs[0].Abandoned {
				t.Fatalf("%+v", recs[0])
			}
			return
		}
		if time.Now().After(end) {
			t.Fatal("no record")
		}
	}
}

func TestHold(t *testing.T) {
	r := newRig(t)
	r.srv.Hold()
	ask := func(host string) *ext {
		c := r.open(message{Kind: "tcp", PID: 5, Host: host, Dst: "192.0.2.1:443"})
		c.want("take") // at once: the system waits for the answer
		return c
	}
	a, b := ask("tunnel.example"), ask("other.example")
	r.srv.Route(r.eng)
	a.want("open")
	b.want("open") // taken already, so the helper carries it
	r.srv.Hold()
	c := ask("tunnel.example")
	r.srv.Off()
	c.want("refuse")
}

func TestUDP(t *testing.T) {
	r := newRig(t)
	r.srv.Route(r.eng)
	r.open(message{Kind: "udp", PID: 5, Dst: "224.0.0.251:5353"}).want("pass")
	// Never passed, though the first address goes out directly: the
	// second must not.
	c := r.open(message{Kind: "udp", PID: 5, Dst: "192.0.2.9:3478"})
	c.want("take")
	got := map[string]string{}
	for _, d := range []string{"192.0.2.9:3478", "203.0.113.5:9", "[2001:db8::1]:7"} {
		c.Write(appendDatagram(nil, netip.MustParseAddrPort(d), []byte("a")))
	}
	for range 3 {
		from, p, err := readDatagram(c.r)
		if err != nil {
			t.Fatal(err)
		}
		got[from.String()] = string(p)
	}
	for a, want := range map[string]string{
		"192.0.2.9:3478":  "direct 192.0.2.9:3478 a",
		"203.0.113.5:9":   "vpn 203.0.113.5:9 a",
		"[2001:db8::1]:7": "direct [2001:db8::1]:7 a",
	} {
		if got[a] != want {
			t.Errorf("%s: %q, want %q", a, got[a], want)
		}
	}
	// An empty datagram is one too.
	c.Write(appendDatagram(nil, netip.MustParseAddrPort("203.0.113.5:9"), nil))
	if _, p, err := readDatagram(c.r); err != nil || string(p) != "vpn 203.0.113.5:9 " {
		t.Fatalf("%q %v", p, err)
	}
}

func TestHello(t *testing.T) {
	r := newRig(t)
	changed := make(chan bool, 4)
	r.srv.Changed = func() { changed <- r.srv.Connected() }
	c := r.open(message{Kind: "hello"})
	c.want("hello")
	if !<-changed {
		t.Fatal("not connected")
	}
	c.Close()
	if <-changed {
		t.Fatal("still connected")
	}
	// Another version is refused, never left to go out unseen.
	c = r.open(message{V: 9, Kind: "tcp", PID: 5, Dst: "192.0.2.1:1"})
	c.want("take")
	c.want("refuse")
}

func TestConversationDeadline(t *testing.T) {
	f := &udpFlow{convs: map[netip.AddrPort]*conversation{}}
	v, _ := f.conversation(netip.MustParseAddrPort("192.0.2.1:1"))
	v.SetReadDeadline(time.Now().Add(time.Hour))
	go func() {
		time.Sleep(20 * time.Millisecond)
		v.SetReadDeadline(time.Now()) // reaches a Read that waits
	}()
	_, err := v.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("%v", err)
	}
	v.Close()
	if len(f.convs) != 0 {
		t.Fatal("still there")
	}
}
