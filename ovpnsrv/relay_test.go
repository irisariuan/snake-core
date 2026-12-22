package ovpnsrv

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// echoServer stands in for openvpn: it answers with what it got and
// from whom.
func echoServer(t *testing.T, tcp bool) netip.AddrPort {
	t.Helper()
	at, err := freePort(tcp)
	if err != nil {
		t.Fatal(err)
	}
	if tcp {
		ln, err := net.Listen("tcp4", at.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					b := make([]byte, 100)
					n, _ := c.Read(b)
					fmt.Fprintf(c, "%s %s", b[:n], c.RemoteAddr())
					c.Close()
				}()
			}
		}()
		return at
	}
	c, err := net.ListenPacket("udp4", at.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			if string(b[:n]) != "quiet" {
				c.WriteTo(fmt.Appendf(nil, "%s %s", b[:n], from), from)
			}
		}
	}()
	return at
}

func testRelay(t *testing.T, tcp bool) (*relay, int) {
	t.Helper()
	target := echoServer(t, tcp)
	port, err := freePort(tcp)
	if err != nil {
		t.Fatal(err)
	}
	r, err := newRelay(tcp, int(port.Port()), target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.close)
	return r, int(port.Port())
}

// ask sends "hello" over a connected socket, which takes an answer only
// from the address it sent to.
func ask(t *testing.T, network, host string, port int) (answer, self string) {
	t.Helper()
	c, err := net.Dial(network, net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("hello"))
	b := make([]byte, 100)
	n, err := c.Read(b)
	if err != nil && err != io.EOF {
		t.Fatalf("%s %s: %v", network, host, err)
	}
	var said, from string
	fmt.Sscan(string(b[:n]), &said, &from)
	if said != "hello" {
		t.Fatalf("%s %s: got %q", network, host, b[:n])
	}
	return from, c.LocalAddr().String()
}

func TestRelay(t *testing.T) {
	hosts := []string{"127.0.0.1"}
	if runtime.GOOS != "darwin" { // which has only the one
		hosts = append(hosts, "127.0.0.2")
	}
	if c, err := net.ListenPacket("udp6", "[::1]:0"); err == nil {
		c.Close()
		hosts = append(hosts, "::1")
	}
	r, port := testRelay(t, false)
	for _, h := range hosts {
		at, self := ask(t, "udp", h, port)
		if got := r.client(at); got != self {
			t.Errorf("udp %s: openvpn's %s is %q, want %q", h, at, got, self)
		}
	}
	r.mu.Lock()
	if r.waiting.Len() != 0 || len(r.flows) != len(hosts) {
		t.Errorf("%d waiting, %d flows; want 0, %d", r.waiting.Len(), len(r.flows), len(hosts))
	}
	r.mu.Unlock()
	_, port = testRelay(t, true)
	for _, h := range hosts {
		ask(t, "tcp", h, port)
	}
}

// Clients openvpn does not answer take a bounded room, and none from
// those it answered.
func TestRelayFlood(t *testing.T) {
	r, port := testRelay(t, false)
	good, _ := ask(t, "udp4", "127.0.0.1", port)
	for range maxWaiting + 50 {
		c, err := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write([]byte("quiet"))
	}
	ask(t, "udp4", "127.0.0.1", port)
	r.mu.Lock()
	waiting, flows, from := r.waiting.Len(), len(r.flows), len(r.from)
	r.mu.Unlock()
	if waiting > maxWaiting || waiting == 0 || flows != waiting+2 || from != flows {
		t.Errorf("%d waiting, %d flows, %d names", waiting, flows, from)
	}
	if r.client(good) == good {
		t.Error("an answered client was dropped")
	}
}
