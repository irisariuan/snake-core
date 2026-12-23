package snakey

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Two devices with the same key (a copied configuration) end each other's
// sessions: they do not go on dialling without a pause. (Mamba and Cobra
// notice only after some seconds that another took their place.)
func TestSessionsThatEndAtOnce(t *testing.T) {
	for _, via := range []string{"quic", "ws"} {
		t.Run(via, func(t *testing.T) {
			s := startServer(t)
			c, err := Import(s.Invite, "macbook")
			if err != nil {
				t.Fatal(err)
			}
			s.admit(t, c)
			c.Transports = []string{via}
			var sessions atomic.Int32
			var tuns []*Tunnel
			for range 2 {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				tun, err := Open(ctx, c.Text(), Options{Logf: func(f string, _ ...any) {
					if strings.HasPrefix(f, "connected over") {
						sessions.Add(1)
					}
				}})
				if err != nil {
					t.Fatal(err)
				}
				defer tun.Close()
				tuns = append(tuns, tun)
			}
			time.Sleep(3 * time.Second)
			if n := sessions.Load(); n < 3 || n > 12 {
				t.Errorf("%d sessions in 3 s", n)
			}
			// Once the other is gone, one connects and stays.
			tuns[0].Close()
			waitFor(t, "a session", func() bool { return tuns[1].Problem() == "" })
			echoTCP(t, tuns[1], 4096)
		})
	}
}
