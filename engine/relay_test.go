package engine

import (
	"io"
	"net"
	"testing"
	"time"
)

// tcpPair is a connection over loopback, which has half closes.
func tcpPair(t *testing.T) (a, b net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if a, err = net.Dial("tcp", l.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if b, err = l.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// A program that ended its side still receives for as long as data comes,
// however long that takes.
func TestRelayGoesOnAfterHalfClose(t *testing.T) {
	const idle = time.Second
	prog, in := tcpPair(t)
	out, site := tcpPair(t)
	over := make(chan struct{})
	go func() { relay(in, out, idle); close(over) }()

	prog.(*net.TCPConn).CloseWrite()
	if _, err := io.ReadAll(site); err != nil {
		t.Fatalf("the site did not see the end of the program's side: %v", err)
	}
	b := make([]byte, 1)
	for start := time.Now(); time.Since(start) < 3*idle; time.Sleep(idle / 20) {
		if _, err := site.Write([]byte("x")); err != nil {
			t.Fatalf("cut after %v: %v", time.Since(start), err)
		}
		if _, err := io.ReadFull(prog, b); err != nil {
			t.Fatalf("cut after %v: %v", time.Since(start), err)
		}
	}
	select {
	case <-over:
		t.Fatal("ended while data came")
	default:
	}
	site.Close()
	select {
	case <-over:
	case <-time.After(10 * time.Second):
		t.Fatal("goes on after both sides ended")
	}
}

// A side that says nothing after the other one ended does not hold the
// connection for ever.
func TestRelayEndsSilentHalf(t *testing.T) {
	prog, in := tcpPair(t)
	out, site := tcpPair(t)
	over := make(chan struct{})
	go func() { relay(in, out, 50*time.Millisecond); close(over) }()
	prog.(*net.TCPConn).CloseWrite()
	select {
	case <-over:
	case <-time.After(10 * time.Second):
		t.Fatal("held open by a silent side")
	}
	if _, err := io.ReadAll(site); err != nil {
		t.Logf("site: %v", err)
	}
}

// A download that the program does not read for a while is not silent.
func TestRelayWaitsForSlowReader(t *testing.T) {
	const idle, size = 200 * time.Millisecond, 64 << 20
	prog, in := tcpPair(t)
	out, site := tcpPair(t)
	go relay(in, out, idle)
	prog.(*net.TCPConn).CloseWrite()
	go func() {
		site.Write(make([]byte, size))
		site.Close()
	}()
	time.Sleep(4 * idle)
	if n, err := io.Copy(io.Discard, prog); n != size || err != nil {
		t.Errorf("%d bytes of %d came: %v", n, size, err)
	}
}
