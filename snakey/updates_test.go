package snakey

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/snakey/snakeytest"
	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
)

// reinvite is the server's invite with some endpoints changed: edit gets
// the endpoints object.
func reinvite(t *testing.T, line string, edit func(ep map[string]any)) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(line, snakeyconf.InvitePrefix))
	if err != nil {
		t.Fatal(err)
	}
	var inv map[string]any
	if err := json.Unmarshal(raw, &inv); err != nil {
		t.Fatal(err)
	}
	edit(inv["endpoints"].(map[string]any))
	raw, _ = json.Marshal(inv)
	return snakeyconf.InvitePrefix + base64.RawURLEncoding.EncodeToString(raw)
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

// A partial invite with neither Krait nor a Mamba key leaves both alone.
func TestPartialInviteKeepsKrait(t *testing.T) {
	s := startServer(t)
	room := strings.Repeat("ab", 32)
	line := reinvite(t, s.Invite, func(ep map[string]any) { ep["krait_meet"], ep["krait_room"] = "https://meet.example.org", room })
	with, err := Import(line, "macbook")
	if err != nil {
		t.Fatal(err)
	}
	only := *with // without the Mamba block Krait has the keys itself
	only.Mamba, only.Cobra, only.Transports = nil, nil, nil
	k := *with.Krait
	k.ServerKey, k.Key, k.Pub = with.Mamba.ServerKey, with.Mamba.Key, with.Mamba.Pub
	only.Krait = &k
	raw, _ := json.Marshal(map[string]any{"v": 1, "server_pin": with.ServerPin, "endpoints": map[string]any{"partial": true}})
	partial := snakeyconf.InvitePrefix + base64.RawURLEncoding.EncodeToString(raw)
	for _, c := range []*Conf{with, &only} {
		before := c.Text()
		if changed, err := c.ApplyInvite(partial); err != nil || changed || c.Text() != before {
			t.Errorf("%v %v: %s", changed, err, c.Text())
		}
	}
}

// Krait's hosts are looked up with all their addresses, a server's with one.
func TestResolver(t *testing.T) {
	one, two := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	tun := &Tunnel{o: Options{
		Resolve:    func(context.Context, string) (netip.Addr, error) { return one, nil },
		ResolveAll: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{one, two}, nil },
	}}
	resolve := tun.resolver([]transport.Target{{Krait: &krait.Target{Meet: "https://meet.example.org", STUN: []string{"stun.example.org:3478"}}}})
	for host, want := range map[string]int{"meet.example.org": 2, "stun.example.org": 2, "vpn.example.org": 1} {
		if as, err := resolve(t.Context(), host); err != nil || len(as) != want {
			t.Errorf("%s: %v %v", host, as, err)
		}
	}
}
