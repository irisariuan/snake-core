package snakey

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/snakey/snakeytest"
)

// reinvite is the server's invite with some endpoints changed: edit gets
// the endpoints object.
func reinvite(t *testing.T, line string, edit func(ep map[string]any)) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(line, invitePrefix))
	if err != nil {
		t.Fatal(err)
	}
	var inv map[string]any
	if err := json.Unmarshal(raw, &inv); err != nil {
		t.Fatal(err)
	}
	edit(inv["endpoints"].(map[string]any))
	raw, _ = json.Marshal(inv)
	return invitePrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not after 10 s", what)
		}
	}
}

// A server that changes its routes tells the tunnel in its session, on
// every protocol; one that changes its invite (here: drops a protocol
// this tunnel does not use) has the tunnel take it and hand it on.
func TestServerChangesReachTunnel(t *testing.T) {
	for _, via := range []string{"mamba", "cobra", "quic", "ws"} {
		t.Run(via, func(t *testing.T) {
			s := startServer(t)
			c, err := Import(s.Invite, "macbook")
			if err != nil {
				t.Fatal(err)
			}
			c.Transports = []string{via}
			s.admit(t, c)
			saved := make(chan string, 4)
			ctx := t.Context()
			tun, err := Open(ctx, c.Text(), Options{Logf: t.Logf, OnInvite: func(conf string) { saved <- conf }})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(tun.Close)
			echoTCP(t, tun, 1<<10)

			extra := netip.MustParsePrefix("10.55.0.0/24")
			if tun.Has(netip.MustParseAddr("10.55.0.1")) {
				t.Fatal("Has an address outside the routes")
			}
			waitFor(t, "the server's session", func() bool { return s.Sessions() == 1 })
			if up, cut := s.SetRoutes(snakeytest.Route, extra); up != 1 || cut != 0 {
				t.Fatalf("refresh: %d updated, %d cut", up, cut)
			}
			waitFor(t, "the new route", func() bool { return tun.Has(netip.MustParseAddr("10.55.0.1")) })
			if !slices.Contains(tun.Routes(), extra) {
				t.Fatalf("routes: %v", tun.Routes())
			}
			echoTCP(t, tun, 1<<10)

			// The server stops offering a protocol this tunnel does
			// not use.
			drop := "ws_url"
			if via == "ws" {
				drop = "quic_addr"
			}
			s.Tell(reinvite(t, s.Invite, func(ep map[string]any) { delete(ep, drop) }))
			select {
			case conf := <-saved:
				next, err := Parse(conf)
				if err != nil {
					t.Fatal(err)
				}
				if (via == "ws") != (next.QUIC == nil) || (via != "ws") != (next.WS == nil) || next.Pin != c.Pin {
					t.Fatalf("saved configuration: %s", conf)
				}
				if tun.Conf() != conf {
					t.Fatal("Conf is not the saved configuration")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the new invite was not handed on")
			}
			// Viper's session ends for a new invite (it has no way to
			// carry one); the tunnel comes back by itself.
			waitFor(t, "connected", func() bool { return !tun.Stats().Connected.IsZero() })
			echoTCP(t, tun, 1<<10)
		})
	}
}

// ApplyInvite: the same invite changes nothing; a new address is taken;
// own keys and a pinned protocol stay; a protocol the server added joins
// an order that lists several.
func TestApplyInvite(t *testing.T) {
	s := startServer(t)
	c, err := Import(s.Invite, "macbook")
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := c.ApplyInvite(s.Invite); err != nil || changed {
		t.Fatalf("same invite: %v %v", changed, err)
	}
	key, pin := c.Mamba.Key, c.Pin

	noCobra := reinvite(t, s.Invite, func(ep map[string]any) {
		delete(ep, "cobra_addr")
		ep["mamba_addr"] = "203.0.113.7:7443"
	})
	if changed, err := c.ApplyInvite(noCobra); err != nil || !changed {
		t.Fatalf("new invite: %v %v", changed, err)
	}
	if c.Cobra != nil || c.Mamba.Addr != "203.0.113.7:7443" || c.Mamba.Key != key || c.Pin != pin {
		t.Fatalf("after: mamba %+v cobra %+v", c.Mamba, c.Cobra)
	}
	if got := strings.Join(c.Transports, ","); got != "mamba,quic,ws" {
		t.Fatalf("order: %s", got)
	}
	// Cobra back: it joins the order, keyed by the Mamba block.
	if changed, err := c.ApplyInvite(s.Invite); err != nil || !changed || c.Cobra == nil || c.Cobra.Key != "" {
		t.Fatalf("Cobra back: %v %v %+v", changed, err, c.Cobra)
	}
	if got := strings.Join(c.Transports, ","); got != "mamba,quic,ws,cobra" {
		t.Fatalf("order: %s", got)
	}
	if _, err := Parse(c.Text()); err != nil {
		t.Fatal(err)
	}
	// One protocol pinned: it stays the only one.
	c.Transports = []string{"viper"}
	c.ApplyInvite(noCobra)
	if got := strings.Join(c.Transports, ","); got != "quic" {
		t.Fatalf("pinned: %s", got)
	}
	// An invite that leaves no way in is refused and changes nothing.
	before := c.Text()
	none := reinvite(t, s.Invite, func(ep map[string]any) {
		for _, k := range []string{"quic_addr", "ws_url", "mamba_addr", "cobra_addr"} {
			delete(ep, k)
		}
	})
	if _, err := c.ApplyInvite(none); err == nil || c.Text() != before {
		t.Fatalf("no way in: %v", err)
	}
	if _, err := c.ApplyInvite("nonsense"); err == nil {
		t.Fatal("nonsense was taken")
	}
}
