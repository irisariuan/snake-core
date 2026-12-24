package control

import (
	"net"
	"net/http"
	"net/netip"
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
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	c := testConfig(t, ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	s := New(Options{Handler: http.NotFoundHandler(), Logf: t.Logf})
	defer s.Close()
	if err := s.Apply(c); err != nil {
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
	l := &limited{Listener: ln, allow: func(a netip.Addr) bool { return a.IsLoopback() }, perIP: map[netip.Addr]int{}}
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
	if l.all != 0 || len(l.perIP) != 0 {
		t.Fatalf("%d counted, %v", l.all, l.perIP)
	}
}
