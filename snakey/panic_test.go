package snakey

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A mistake (a panic) in a running tunnel ends neither the process, which
// holds a phone's VPN, nor the tunnel: it dials again.
func TestRunningTunnelPanics(t *testing.T) {
	s := startServer(t)
	c, err := Import(s.Invite, "macbook")
	if err != nil {
		t.Fatal(err)
	}
	s.admit(t, c)
	c.Transports = []string{"mamba"}
	var connected, caught atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tun, err := Open(ctx, c.Text(), Options{Logf: func(f string, a ...any) {
		switch l := fmt.Sprintf(f, a...); {
		case strings.Contains(l, "a mistake in Snake"):
			caught.Add(1)
		case strings.HasPrefix(l, "connected over") && connected.Add(1) == 2:
			panic("a mistake")
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	tun.Reconnect()
	waitFor(t, "a mistake", func() bool { return caught.Load() == 1 })
	// Meanwhile the stack holds nothing for a session that is not there.
	if done := tun.stackSession(); done != nil && tun.Problem() != "" {
		select {
		case <-done:
		default:
			t.Error("the stack still has the session that failed")
		}
	}
	waitFor(t, "the next session", func() bool { return tun.Problem() == "" })
	echoTCP(t, tun, 4096)
	if n := connected.Load(); n != 3 {
		t.Errorf("%d sessions", n)
	}
}

func (t *Tunnel) stackSession() <-chan struct{} {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.stack.sessionDone()
}
