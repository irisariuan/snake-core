package snakey

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"github.com/irisariuan/snake-core/snakey/snakeytest"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
)

var (
	gateway = snakeytest.Gateway
	device  = snakeytest.Device
)

type server struct{ *snakeytest.Server }

func startServer(t *testing.T) *server {
	t.Helper()
	s, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return &server{s}
}

func (s *server) admit(t *testing.T, c *Conf) {
	t.Helper()
	if err := s.Allow(c.Pin); err != nil {
		t.Fatal(err)
	}
	if k := c.MambaPub(); k != "" {
		if err := s.AllowMamba(c.Pin, k); err != nil {
			t.Fatal(err)
		}
	}
}

func open(t *testing.T, c *Conf) *Tunnel {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tun, err := Open(ctx, c.Text(), Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tun.Close)
	if p := tun.Problem(); p != "" {
		t.Fatalf("not connected: %s", p)
	}
	return tun
}

func echoTCP(t *testing.T, tun *Tunnel, size int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := tun.DialContext(ctx, "tcp", netip.AddrPortFrom(gateway, 7).String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	want := make([]byte, size)
	rand.Read(want)
	go c.Write(want)
	got := make([]byte, size)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("the echo differs from what was sent")
	}
}

func TestImportAndCarry(t *testing.T) {
	for _, via := range []string{"mamba", "mamba+passthrough", "cobra", "cobra+passthrough", "quic", "quic+bbr", "ws"} {
		t.Run(via, func(t *testing.T) {
			s := startServer(t)
			c, err := Import(s.Invite, "macbook")
			if err != nil {
				t.Fatal(err)
			}
			if v, ok := strings.CutSuffix(via, "+passthrough"); ok {
				via, c.Passthrough = v, true
			}
			if via == "quic+bbr" {
				via = "quic"
				c.QUIC.Congestion = "bbr"
			}
			if !auth.ValidPin(c.Pin) || !strings.Contains(c.Key, "PRIVATE KEY") {
				t.Fatalf("import made no usable key: pin %q", c.Pin)
			}
			c.Transports = []string{via}
			s.admit(t, c)
			tun := open(t, c)

			if st := tun.Stats(); st.Transport != via || st.Connected.IsZero() {
				t.Fatalf("stats = %+v, want connected over %s", st, via)
			}
			echoTCP(t, tun, 1<<20)

			u, err := tun.DialContext(context.Background(), "udp", netip.AddrPortFrom(gateway, 7).String())
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			u.SetDeadline(time.Now().Add(10 * time.Second))
			u.Write([]byte("ping"))
			buf := make([]byte, 16)
			if n, err := u.Read(buf); err != nil || string(buf[:n]) != "ping" {
				t.Fatalf("udp echo = %q, %v", buf[:n], err)
			}

			if st := tun.Stats(); st.Rx < 1<<20 || st.Tx < 1<<20 {
				t.Errorf("counters = %d received, %d sent; want over 1 MB each", st.Rx, st.Tx)
			}
			// Over quic the resolvers come a moment after the session.
			var got []netip.Addr
			for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				if got = tun.DNS(); len(got) > 0 {
					break
				}
			}
			if len(got) != 1 || got[0] != gateway {
				t.Errorf("DNS = %v", got)
			}
		})
	}
}

// The server only carries the routes it announced; the tunnel must say
// so, so that a policy falls back or blocks instead of sending packets
// the server drops.
func TestHasFollowsServerRoutes(t *testing.T) {
	s := startServer(t)
	c, err := Import(s.Invite, "macbook")
	if err != nil {
		t.Fatal(err)
	}
	s.admit(t, c)
	tun := open(t, c)
	for addr, want := range map[string]bool{
		"10.99.0.1":   true,
		"10.99.0.200": true,
		"1.1.1.1":     false, // not in the server's routes
		"fd00::1":     false, // no IPv6 address was assigned
	} {
		if got := tun.Has(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Has(%s) = %v, want %v", addr, got, want)
		}
	}
	if _, err := tun.DialContext(context.Background(), "tcp", "1.1.1.1:443"); err == nil {
		t.Error("a destination outside the server's routes was dialled")
	}
}

func TestRefusedUntilAllowed(t *testing.T) {
	s := startServer(t)
	c, err := Import(s.Invite, "macbook")
	if err != nil {
		t.Fatal(err)
	}
	c.Transports = []string{"ws"} // the path that answers a stranger at all
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tun, err := Open(ctx, c.Text(), Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	// Not let in, and the tunnel says so and carries nothing.
	if tun.Problem() == "" || tun.Problem() == "connecting" {
		t.Fatalf("a device the server does not know: Problem = %q", tun.Problem())
	}
	if !tun.NeverUp() {
		t.Error("NeverUp = false before the first session")
	}
	if tun.Has(gateway) || !strings.HasPrefix(tun.WhyNot(gateway), "is not connected") {
		t.Fatalf("Has = %v, WhyNot = %q", tun.Has(gateway), tun.WhyNot(gateway))
	}
	// The owner allows the device: the same tunnel connects by itself.
	s.admit(t, c)
	tun.Reconnect()
	for end := time.Now().Add(15 * time.Second); tun.Problem() != "" && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	if tun.NeverUp() {
		t.Error("NeverUp = true after a session")
	}
	if p := tun.Problem(); p != "" {
		t.Fatalf("still not connected after the device was allowed: %s", p)
	}
	echoTCP(t, tun, 4096)
}

func TestReconnect(t *testing.T) {
	s := startServer(t)
	c, err := Import(s.Invite, "macbook")
	if err != nil {
		t.Fatal(err)
	}
	s.admit(t, c)
	tun := open(t, c)
	echoTCP(t, tun, 4096)
	first := tun.Stats().Connected

	// As after sleep: the session is dropped and a new one comes up;
	// a connection asked for meanwhile waits for it.
	tun.Reconnect()
	if !tun.Stats().Connected.IsZero() {
		t.Fatal("still marked connected right after Reconnect")
	}
	echoTCP(t, tun, 4096)
	if again := tun.Stats().Connected; again.IsZero() || !again.After(first) {
		t.Fatalf("no new session: first %v, now %v", first, again)
	}
}

func TestImportRefusesBadInvites(t *testing.T) {
	s := startServer(t)
	for name, line := range map[string]string{
		"not an invite": "hello",
		"cut short":     s.Invite[:len(s.Invite)-9],
		"empty":         snakeyconf.InvitePrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1}`)),
		"newer version": snakeyconf.InvitePrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"v":2}`)),
	} {
		if _, err := Import(line, "macbook"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Import(s.Invite, "  "); err == nil {
		t.Error("a device without a name was accepted")
	}
	if !IsInvite("  " + s.Invite + "\n") {
		t.Error("IsInvite does not know an invite")
	}
}

var _ = net.IPv4len
var _ http.Handler

func TestCongestionSetting(t *testing.T) {
	s := startServer(t)
	c, err := Import(s.Invite, "macbook")
	if err != nil {
		t.Fatal(err)
	}
	c.QUIC.Congestion = "cubic"
	if _, err := Parse(c.Text()); err == nil {
		t.Fatal("an unknown congestion control was taken")
	}
}

// The snake family: Import offers all three in the server's order, the
// snake names work as transport names, and a tunnel pinned to one
// protocol uses that one.
func TestProtocolChoice(t *testing.T) {
	s := startServer(t)
	c, err := Import(s.Invite, "macbook")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Offered(), ","); got != "mamba,cobra,quic,ws" {
		t.Fatalf("offered = %s", got)
	}
	if got := strings.Join(c.Transports, ","); got != "mamba,cobra,quic,ws" {
		t.Fatalf("transports = %s", got)
	}
	if c.Mamba == nil || c.Mamba.Pub == "" || c.Mamba.Key == "" {
		t.Fatalf("no mamba key made: %+v", c.Mamba)
	}
	// Cobra shares the Mamba key: it keeps no copy of its own.
	if c.Cobra == nil || c.Cobra.Addr == "" || c.Cobra.Key != "" || c.MambaPub() != c.Mamba.Pub {
		t.Fatalf("cobra: %+v", c.Cobra)
	}
	for name, want := range map[string]string{"viper": "Viper", "boa": "Boa", "mamba": "Mamba", "quic": "Viper", "ws": "Boa", "cobra": "Cobra"} {
		if got := snakeyconf.ProtocolName(name); got != want {
			t.Errorf("ProtocolName(%s) = %s, want %s", name, got, want)
		}
	}
	s.admit(t, c)
	c.Transports = []string{"Boa"}
	if st := open(t, c).Stats(); st.Transport != "ws" {
		t.Fatalf("pinned to Boa, connected over %s", st.Transport)
	}
	// A pub that is not the key's is refused.
	bad := *c
	m := *c.Mamba
	m.Pub = c.Mamba.ServerKey
	bad.Mamba = &m
	if _, err := Parse(bad.Text()); err == nil || !strings.Contains(err.Error(), "mamba pub") {
		t.Fatalf("Parse with a wrong pub: %v", err)
	}
	// An older conf without mamba still parses; listing mamba then fails.
	old := *c
	old.Mamba, old.Cobra = nil, nil
	old.Transports = nil
	if _, err := Parse(old.Text()); err != nil {
		t.Fatal(err)
	}
	old.Transports = []string{"mamba"}
	if _, err := Parse(old.Text()); err == nil {
		t.Fatal("mamba listed without settings was accepted")
	}
	// Cobra without Mamba must carry its own keys.
	old.Transports = nil
	old.Cobra = &Cobra{Addr: c.Cobra.Addr}
	if _, err := Parse(old.Text()); err == nil || !strings.Contains(err.Error(), "cobra") {
		t.Fatalf("cobra without keys: %v", err)
	}
	old.Cobra = &Cobra{Addr: c.Cobra.Addr, ServerKey: c.Mamba.ServerKey, Key: c.Mamba.Key, Pub: c.Mamba.Pub, Lanes: 2}
	old.Transports = []string{"cobra"}
	if _, err := Parse(old.Text()); err != nil {
		t.Fatal(err)
	}
	old.Cobra.Lanes = 99
	if _, err := Parse(old.Text()); err == nil {
		t.Fatal("99 lanes accepted")
	}
}

// A tunnel whose public address is stale (a public IP that changed)
// still connects at the server's address on this network (SetLocal, the
// router at home), and its problem names the address it knocked at.
func TestLocalAddressFirst(t *testing.T) {
	for _, via := range []string{"mamba", "cobra", "quic"} {
		t.Run(via, func(t *testing.T) {
			s := startServer(t)
			c, err := Import(s.Invite, "macbook")
			if err != nil {
				t.Fatal(err)
			}
			c.Transports = []string{via}
			s.admit(t, c)
			stale := func(addr string) string {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					t.Fatal(err)
				}
				return net.JoinHostPort("192.0.2.1", port)
			}
			c.QUIC.Addr = stale(c.QUIC.Addr)
			c.Mamba.Addr = stale(c.Mamba.Addr)
			c.Cobra.Addr = stale(c.Cobra.Addr)

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			tun, err := Open(ctx, c.Text(), Options{Logf: t.Logf})
			if err != nil {
				t.Fatal(err)
			}
			defer tun.Close()
			if p := tun.Problem(); !strings.Contains(p, "server address 192.0.2.1") {
				t.Fatalf("Problem = %q, want it to name the address tried", p)
			}

			tun.SetLocal(netip.MustParseAddr("127.0.0.1"))
			for end := time.Now().Add(15 * time.Second); tun.Problem() != "" && time.Now().Before(end); {
				time.Sleep(50 * time.Millisecond)
			}
			if p := tun.Problem(); p != "" {
				t.Fatalf("not connected at the local address: %s", p)
			}
			if st := tun.Stats(); st.Transport != via {
				t.Fatalf("transport = %q, want %q", st.Transport, via)
			}
			echoTCP(t, tun, 4096)
		})
	}
}

func TestExplainCobra(t *testing.T) {
	got := explainCobra("Cobra (cobra): cobra: read tcp 127.0.0.1:1->127.0.0.1:2: i/o timeout\n  Boa (ws): x")
	if !strings.Contains(got, "did not answer Cobra") || !strings.Contains(got, "Boa (ws): x") || strings.Contains(got, "i/o timeout") {
		t.Fatalf("explainCobra: %q", got)
	}
}

// TestPassOverCobra checks that a pass token's Cobra address makes a
// working Cobra tunnel, with the identity's Mamba key.
func TestPassOverCobra(t *testing.T) {
	s := startServer(t)
	id, err := NewIdentity("phone")
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.Pass("p1", id.Pin, id.MambaPub)
	if err != nil {
		t.Fatal(err)
	}
	c, err := FromPass(token, id)
	if err != nil {
		t.Fatal(err)
	}
	if c.Cobra == nil || !slices.Contains(c.Transports, "cobra") {
		t.Fatalf("pass gave no Cobra: %+v, order %v", c.Cobra, c.Transports)
	}
	c.Transports = []string{"cobra"}
	tun := open(t, c)
	if st := tun.Stats(); st.Transport != "cobra" {
		t.Fatalf("connected over %q, want cobra", st.Transport)
	}
	echoTCP(t, tun, 1<<16)

	// A pass from a server with Cobra but no Mamba: Cobra keeps the keys.
	tok, _ := pass.ParseToken(token)
	tok.MambaAddr = ""
	c, err = FromPass(tok.String(), id)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mamba != nil || c.Cobra == nil || c.Cobra.Key != id.MambaKey || c.Cobra.Pub != id.MambaPub || c.Cobra.ServerKey != tok.MambaKey {
		t.Fatalf("cobra without mamba: %+v", c.Cobra)
	}
}
