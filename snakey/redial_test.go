package snakey

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// Another network while the tunnel dials: the dial starts again at once,
// and does not wait for the old one to give up.
func TestReconnectWhileDialling(t *testing.T) {
	s := startServer(t)
	c, err := Import(s.Invite, "macbook")
	if err != nil {
		t.Fatal(err)
	}
	s.admit(t, c)
	c.Transports = []string{"mamba"}
	_, port, err := net.SplitHostPort(c.Mamba.Addr)
	if err != nil {
		t.Fatal(err)
	}
	// An address where nothing answers.
	silent, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.2", port))
	if err != nil {
		t.Skip(err)
	}
	defer silent.Close()
	c.Mamba.Addr = net.JoinHostPort("server.example", port)
	var stale atomic.Bool
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tun, err := Open(ctx, c.Text(), Options{Logf: t.Logf, Resolve: func(context.Context, string) (netip.Addr, error) {
		if stale.Load() {
			return netip.MustParseAddr("127.0.0.2"), nil
		}
		return netip.MustParseAddr("127.0.0.1"), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if p := tun.Problem(); p != "" {
		t.Fatal(p)
	}
	stale.Store(true)
	tun.Reconnect()
	silent.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, _, err := silent.ReadFrom(make([]byte, 2048)); err != nil {
		t.Fatal(err) // no dial
	}
	stale.Store(false)
	began := time.Now()
	tun.Reconnect()
	waitFor(t, "the tunnel to connect", func() bool { return tun.Problem() == "" })
	if d := time.Since(began); d > 3*time.Second {
		t.Errorf("connected after %v: the old dial (5 s) was waited for", d)
	}
}
