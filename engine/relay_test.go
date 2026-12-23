package engine

import (
	"bytes"
	"io"
	"net"
	"os"
	"runtime"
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

// Connections that wait hold little memory: an iPhone ends the VPN when the
// core takes more than about 50 MB.
func TestIdleConnectionsHoldLittleMemory(t *testing.T) {
	const conns = 100
	held := func(answer int, wait time.Duration, serve func(in, out net.Conn), dial func() (net.Conn, net.Conn)) int64 {
		heap := func() int64 {
			runtime.GC() // twice: a pool lets go of its buffers in the second
			runtime.GC()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			return int64(m.HeapAlloc)
		}
		before := heap()
		for range conns {
			prog, in := dial()
			out, site := dial()
			go serve(in, out)
			b := make([]byte, answer)
			for range 3 { // a question and its answer
				prog.Write(b[:10])
				if _, err := io.ReadFull(site, b[:10]); err != nil {
					t.Fatal(err)
				}
				site.Write(b)
				if _, err := io.ReadFull(prog, b); err != nil {
					t.Fatal(err)
				}
			}
		}
		time.Sleep(wait)
		return (heap() - before) / conns
	}
	for answer, wait := range map[int]time.Duration{100: 0, 100_000: largeFor + time.Second/2} {
		if n := held(answer, wait, func(in, out net.Conn) { relay(in, out, time.Minute) }, func() (net.Conn, net.Conn) { return tcpPair(t) }); n > 32<<10 {
			t.Errorf("an idle TCP connection holds %d bytes after an answer of %d", n, answer)
		}
	}
	e := New(nil)
	e.udpBuffer = udpBuffer("ios")
	if n := held(100, 0, e.relayUDP, func() (net.Conn, net.Conn) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return a, b
	}); n > 32<<10 {
		t.Errorf("an idle UDP conversation holds %d bytes", n)
	}
}

// Much data at once goes through whole, by small and large buffers in turn.
func TestRelayCarriesAll(t *testing.T) {
	prog, in := tcpPair(t)
	out, site := tcpPair(t)
	go relay(in, out, time.Minute)
	want := make([]byte, 3<<20)
	for i := range want {
		want[i] = byte(i * 7 >> 3)
	}
	go func() {
		for rest, n := want, 1; len(rest) > 0; n = n*3 + 1 {
			if n > 1<<20 {
				n = 1
			}
			m := min(n, len(rest))
			site.Write(rest[:m])
			rest = rest[m:]
		}
		site.Close()
	}()
	got, err := io.ReadAll(prog)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("%d bytes of %d came, or others: %v", len(got), len(want), err)
	}
}

// A datagram longer than the first buffer is lost, the ones after it come.
func TestLongDatagramsOnAnIPhone(t *testing.T) {
	e := New(nil)
	e.udpBuffer = 1000
	prog, in := net.Pipe()
	out, site := net.Pipe()
	defer prog.Close()
	defer site.Close()
	go e.relayUDP(datagramPipe{in}, datagramPipe{out})
	go func() {
		for _, n := range []int{500, 5000, 5001, 60000} {
			prog.Write(make([]byte, n))
		}
	}()
	b := make([]byte, udpMax)
	for _, want := range []int{500, 5001, 60000} {
		site.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, err := site.Read(b); n != want || err != nil {
			t.Fatalf("%d bytes came, want %d: %v", n, want, err)
		}
	}
}

// datagramPipe reads as a socket for datagrams does: what does not fit is
// lost.
type datagramPipe struct{ net.Conn }

func (p datagramPipe) Read(b []byte) (int, error) {
	all := make([]byte, udpMax)
	n, err := p.Conn.Read(all)
	return copy(b, all[:n]), err
}

// A little data now and then does not keep the large buffer.
func TestLittleDataNeedsNoLargeBuffer(t *testing.T) {
	src := &slowSource{}
	var p progress
	p.base = time.Now()
	copyStream(io.Discard, src, &p)
	if src.last != 4<<10 {
		t.Errorf("read with %d bytes after much data", src.last)
	}
}

// slowSource brings 100 KB, and then a byte each 100 ms for longer than
// largeFor.
type slowSource struct {
	net.Conn
	reads, last int
	deadline    time.Time
}

func (s *slowSource) SetReadDeadline(t time.Time) error { s.deadline = t; return nil }

func (s *slowSource) Read(b []byte) (int, error) {
	s.reads, s.last = s.reads+1, len(b)
	if s.reads <= 3 {
		return len(b), nil
	}
	if s.reads > 28 {
		return 0, io.EOF
	}
	time.Sleep(100 * time.Millisecond)
	if !s.deadline.IsZero() && time.Now().After(s.deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	return 1, nil
}
