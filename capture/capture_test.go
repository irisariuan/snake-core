package capture

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// The "device" of these tests is wireguard-go's in-memory TUN: programs
// dial through its Net, and the packets they send come out of the device
// the capture reads.

type rec struct {
	mu       sync.Mutex
	tcp, udp []netip.AddrPort
	src      []netip.AddrPort
	refuse   map[netip.AddrPort]bool
}

func (h *rec) TCP(src, dst netip.AddrPort, accept func() (net.Conn, error), reject func()) {
	h.mu.Lock()
	h.tcp = append(h.tcp, dst)
	h.src = append(h.src, src)
	no := h.refuse[dst]
	h.mu.Unlock()
	if no {
		reject()
		return
	}
	c, err := accept()
	if err != nil {
		return
	}
	defer c.Close()
	// Echo with a prefix, so the test sees the handler's side answered.
	buf := make([]byte, 1024)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			c.Write(append([]byte("echo:"), buf[:n]...))
		}
		if err != nil {
			return
		}
	}
}

func (h *rec) UDP(src, dst netip.AddrPort, c net.Conn) {
	h.mu.Lock()
	h.udp = append(h.udp, dst)
	h.mu.Unlock()
	defer c.Close()
	buf := make([]byte, 1500)
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		c.Write(append([]byte("echo:"), buf[:n]...))
	}
}

func setup(t *testing.T, h Handler) *netstack.Net {
	t.Helper()
	local := []netip.Addr{netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("fd77::2")}
	dev, tnet, err := netstack.CreateNetTUN(local, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(dev, h, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return tnet
}

func TestTCPAnyDestination(t *testing.T) {
	h := &rec{}
	tnet := setup(t, h)
	for _, dst := range []string{"93.184.216.34:443", "[2606:2800:220:1::1]:8080"} {
		c, err := tnet.DialTCPAddrPort(netip.MustParseAddrPort(dst))
		if err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 10)
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
		if string(got) != "echo:hello" {
			t.Fatalf("%s: got %q", dst, got)
		}
		c.Close()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.tcp) != 2 || h.tcp[0].String() != "93.184.216.34:443" || h.tcp[1].String() != "[2606:2800:220:1::1]:8080" {
		t.Fatalf("destinations: %v", h.tcp)
	}
	if h.src[0].Addr().String() != "10.77.0.2" || h.src[1].Addr().String() != "fd77::2" {
		t.Fatalf("sources: %v", h.src)
	}
}

func TestTCPReject(t *testing.T) {
	dst := netip.MustParseAddrPort("198.51.100.1:443")
	h := &rec{refuse: map[netip.AddrPort]bool{dst: true}}
	tnet := setup(t, h)
	start := time.Now()
	if c, err := tnet.DialTCPAddrPort(dst); err == nil {
		c.Close()
		t.Fatal("refused connection was accepted")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("refusal took %v: want an immediate reset, not a timeout", d)
	}
}

func TestTCPLargeTransfer(t *testing.T) {
	tnet := setup(t, sink{})
	c, err := tnet.DialTCPAddrPort(netip.MustParseAddrPort("203.0.113.5:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	want := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	go func() {
		c.Write(want)
		c.CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes back, want %d identical", len(got), len(want))
	}
}

// sink sends everything straight back.
type sink struct{}

func (sink) TCP(_, _ netip.AddrPort, accept func() (net.Conn, error), _ func()) {
	c, err := accept()
	if err != nil {
		return
	}
	defer c.Close()
	io.Copy(c, c)
}
func (sink) UDP(_, _ netip.AddrPort, c net.Conn) { c.Close() }

func TestUDP(t *testing.T) {
	h := &rec{}
	tnet := setup(t, h)
	for _, dst := range []string{"8.8.8.8:53", "[2001:4860:4860::8888]:53"} {
		c, err := tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(dst))
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		for _, msg := range []string{"one", "two"} {
			if _, err := c.Write([]byte(msg)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			n, err := c.Read(buf)
			if err != nil {
				t.Fatalf("%s: %v", dst, err)
			}
			if string(buf[:n]) != "echo:"+msg {
				t.Fatalf("%s: got %q", dst, buf[:n])
			}
		}
		c.Close()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// One conversation per destination, not one per datagram.
	if len(h.udp) != 2 || h.udp[0].String() != "8.8.8.8:53" || h.udp[1].String() != "[2001:4860:4860::8888]:53" {
		t.Fatalf("conversations: %v", h.udp)
	}
}

// slowAccept answers only after the program gave up on its attempt.
type slowAccept struct{ got chan error }

func (h slowAccept) TCP(_, _ netip.AddrPort, accept func() (net.Conn, error), _ func()) {
	time.Sleep(500 * time.Millisecond)
	c, err := accept()
	if c != nil {
		c.Close()
	}
	h.got <- err
}

func (slowAccept) UDP(_, _ netip.AddrPort, c net.Conn) { c.Close() }

// A program that cancels its attempt before the handler accepts (as
// Happy Eyeballs does with the slower attempts) answers the late
// SYN-ACK with a reset: accept says ErrAbandoned.
func TestAbandonedAttempt(t *testing.T) {
	h := slowAccept{got: make(chan error, 1)}
	tnet := setup(t, h)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if c, err := tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("192.0.2.80:443")); err == nil {
		c.Close()
		t.Fatal("connected")
	}
	select {
	case err := <-h.got:
		if !errors.Is(err, ErrAbandoned) {
			t.Fatalf("accept: %v, want ErrAbandoned", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler never accepted")
	}
}
