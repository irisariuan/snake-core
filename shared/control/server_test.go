package control

import (
	"context"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func testConfig(t *testing.T, port int) *Config {
	t.Helper()
	c := &Config{On: true, Port: port}
	if err := c.Fill("test"); err != nil {
		t.Fatal(err)
	}
	return c
}

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(what)
		}
	}
}

// A port in use is tried again until it is free.
func TestListensOncePortIsFree(t *testing.T) {
	old := relisten
	relisten = 20 * time.Millisecond
	defer func() { relisten = old }()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{Handler: http.NotFoundHandler(), Logf: t.Logf})
	defer s.Close()
	if err := s.Apply(testConfig(t, ln.Addr().(*net.TCPAddr).Port)); err == nil {
		t.Fatal("no error with the port in use")
	}
	if st := s.Status(); st.Running || st.Error == "" {
		t.Fatalf("status %+v", st)
	}
	ln.Close()
	wait(t, "never listened", func() bool { st := s.Status(); return st.Running && st.Error == "" })
	if err := s.Rebind(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s.Status().Running {
		t.Fatal("runs after Close")
	}
}

// The port is free at once, also just after listening began.
func TestRebindsAtOnce(t *testing.T) {
	s := New(Options{Handler: http.NotFoundHandler(), Logf: t.Logf})
	defer s.Close()
	// Not a port that the system gives out by itself: a test of another package
	// could get it between two times.
	var err error
	for range 20 {
		if err = s.Apply(testConfig(t, 20000+rand.IntN(10000))); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	for range 200 {
		if err := s.Rebind(); err != nil {
			t.Fatal(err)
		}
	}
}

// One address cannot take every connection; closed ones count no more.
func TestConnectionsPerAddress(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := newLimited(ln, func(a netip.Addr) bool { return a.IsLoopback() })
	defer l.Close()
	got := make(chan net.Conn, 2*maxPerAddr)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			got <- c
		}
	}()
	for range maxPerAddr + 3 {
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	wait(t, "too few let in", func() bool { return len(got) == maxPerAddr })
	time.Sleep(50 * time.Millisecond)
	if len(got) != maxPerAddr {
		t.Fatalf("%d let in", len(got))
	}
	for range maxPerAddr {
		c := <-got
		c.Close()
		c.Close()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conns != 0 || len(l.pending) != 0 || len(l.perIP) != 0 {
		t.Fatalf("%d and %d counted, %v", l.conns, len(l.pending), l.perIP)
	}
}

// Strangers that only connect do not keep a controller out, nor do they end
// its connection.
func TestStrangersDoNotLockOut(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := testConfig(t, ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	phone := testConfig(t, 0)
	pin, err := phone.Pin()
	if err != nil {
		t.Fatal(err)
	}
	c.Controllers = []Controller{{Name: "Phone", Pin: pin}}
	here, err := c.Pin()
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if by, ok := Caller(r.Context()); !ok || by.Name != "Phone" || by.Pin != pin {
			t.Errorf("caller %+v, %v", by, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	}), Logf: t.Logf})
	defer s.Close()
	if err := s.Apply(c); err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(c.Port))
	conf, err := Computer{Pin: here, Cert: phone.Cert, Key: phone.Key}.TLS()
	if err != nil {
		t.Fatal(err)
	}
	client := func() *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: conf}}
	}
	old := client()
	dials := 0
	old.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
		dials++
		return (&net.Dialer{}).DialContext(ctx, network, a)
	}
	ask := func(h *http.Client) {
		t.Helper()
		resp, err := h.Get("https://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatal(resp.Status)
		}
	}
	ask(old)
	for i := range 3 * maxPending { // from many addresses, all silent
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(1+i/4))}}
		c, err := d.Dial("tcp4", addr)
		if err != nil {
			t.Skip("no other loopback addresses here: ", err)
		}
		defer c.Close()
	}
	ask(client())
	ask(old)
	if dials != 1 {
		t.Fatal("its open connection was ended")
	}
}

// Strangers that connect again as soon as they are closed push out each
// other, not a controller that is slow; and there are never too many.
func TestStrangersPushOutEachOther(t *testing.T) {
	l := newLimited(nil, nil)
	open := map[*limitedConn]bool{}
	add := func(ip netip.Addr) *limitedConn {
		c := &limitedConn{l: l, ip: ip}
		old, ok := l.add(c)
		if !ok {
			return nil
		}
		open[c] = true
		if old != nil {
			l.remove(old)
			delete(open, old)
		}
		if len(open) > maxConns {
			t.Fatal("too many")
		}
		return c
	}
	from := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 168, 1, byte(i)}) }
	for i := range maxPending {
		add(from(i % 4))
	}
	phone := add(from(100))
	for i := range 10 * maxPending {
		add(from(i % 4))
	}
	if !open[phone] {
		t.Fatal("the controller was pushed out")
	}
	for i := range 2 * maxConns {
		if c := add(from(101 + i/4)); c != nil {
			l.known(c)
		}
	}
	if l.conns != maxConns || add(from(200)) != nil {
		t.Fatalf("%d controllers", l.conns)
	}
}

func TestSaveReplaces(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.json")
	for _, port := range []int{7001, 7002} {
		if err := testConfig(t, port).Save(p); err != nil {
			t.Fatal(err)
		}
		if c, err := Load(p); err != nil || c.Port != port {
			t.Fatalf("%+v, %v", c, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".control-*")); len(left) != 0 {
		t.Fatal(left)
	}
}

// A connection that came through a tunnel is served as one on the port, with
// the same check of who it is; while off it is closed.
func TestTake(t *testing.T) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	c, phone, other := testConfig(t, ln.Addr().(*net.TCPAddr).Port), testConfig(t, 0), testConfig(t, 0)
	ln.Close()
	pin, _ := phone.Pin()
	here, _ := c.Pin()
	c.Controllers = []Controller{{Name: "Phone", Pin: pin}}
	s := New(Options{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }),
		Allow: func(netip.Addr) bool { return false }, Logf: t.Logf})
	defer s.Close()
	get := func(who *Config) error {
		conf, err := Computer{Pin: here, Cert: who.Cert, Key: who.Key}.TLS()
		if err != nil {
			t.Fatal(err)
		}
		tr := &http.Transport{TLSClientConfig: conf, DialContext: func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			go s.Take(b)
			return a, nil
		}}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: tr}).Get("https://10.9.0.1/")
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Error(resp.Status)
		}
		return nil
	}
	if get(phone) == nil {
		t.Error("answered while off")
	}
	if err := s.Apply(c); err != nil {
		t.Fatal(err)
	}
	if err := get(phone); err != nil {
		t.Error(err)
	}
	if get(other) == nil {
		t.Error("answered a stranger")
	}
	if err := s.Rebind(); err != nil {
		t.Fatal(err)
	}
	if err := get(phone); err != nil {
		t.Error("after listening anew:", err)
	}
	s.Close()
	if get(phone) == nil {
		t.Error("answered after Close")
	}
}
