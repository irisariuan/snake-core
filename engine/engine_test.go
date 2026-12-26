package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// world is everything outside the device: servers reached directly or
// through a tunnel answer with the way they were reached, and a resolver
// answers from a table.
type world struct {
	hold     func(via, network string, dst netip.AddrPort) net.Conn // where not nil: the far side, but of lookups
	mu       sync.Mutex
	apps     map[uint16]config.App // by source port
	dns      map[string][]string   // name -> CNAME target or addresses
	asked    []string              // "via name"
	askedAt  []string              // "via resolver-address", per query
	down     map[string]bool       // tunnels that fail to connect
	onDial   func()                // called in each direct dial
	onTunnel func()                // called in each dial through a tunnel
	// dnsVia are answers that differ by the way asked: "via name" -> as
	// dns, or "NXDOMAIN", "SERVFAIL".
	dnsVia map[string][]string
	// secure, if set, is the far side of connections to port 443.
	secure func(via string) net.Conn
	keys   []tls.EncryptedClientHelloKey // the ECH keys of that one
	ech    map[string][]byte             // name -> the ECH keys in its HTTPS record
	cut    bool                          // answers over UDP do not fit
}

func (w *world) serve(via, network string, dst netip.AddrPort) net.Conn {
	if w.secure != nil && network == "tcp" && dst.Port() == 443 {
		return w.secure(via)
	}
	if w.hold != nil && dst.Port() != 53 {
		return w.hold(via, network, dst)
	}
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		if network == "udp" && dst.Port() == 53 {
			buf := make([]byte, 4096)
			for {
				n, err := b.Read(buf)
				if err != nil {
					return
				}
				w.mu.Lock()
				w.askedAt = append(w.askedAt, via+" "+dst.Addr().String())
				w.mu.Unlock()
				if resp := w.answer(via, buf[:n]); resp != nil {
					if w.cut { // only the header and the question, marked as cut off
						var m dnsmessage.Message
						m.Unpack(resp)
						m.Truncated, m.Answers = true, nil
						resp, _ = m.Pack()
					}
					b.Write(resp)
				}
			}
		}
		if network == "tcp" && dst.Port() == 53 {
			for {
				var n [2]byte
				if _, err := io.ReadFull(b, n[:]); err != nil {
					return
				}
				q := make([]byte, int(n[0])<<8|int(n[1]))
				if _, err := io.ReadFull(b, q); err != nil {
					return
				}
				w.mu.Lock()
				w.askedAt = append(w.askedAt, via+" tcp "+dst.Addr().String())
				w.mu.Unlock()
				resp := w.answer(via, q)
				b.Write(append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...))
			}
		}
		if network == "udp" {
			buf := make([]byte, 4096)
			for {
				n, err := b.Read(buf)
				if err != nil {
					return
				}
				b.Write([]byte(via + ":" + string(buf[:n])))
			}
		}
		io.WriteString(b, via+":"+dst.String())
	}()
	return a
}

func (w *world) answer(via string, q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	qu, err := p.Question()
	if err != nil {
		return nil
	}
	name := cleanName(qu.Name.String())
	w.mu.Lock()
	w.asked = append(w.asked, via+" "+name)
	special, isSpecial := w.dnsVia[via+" "+name]
	w.mu.Unlock()
	hdr := dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true}
	if len(special) == 1 {
		switch special[0] {
		case "NXDOMAIN":
			hdr.RCode, special = dnsmessage.RCodeNameError, nil
		case "SERVFAIL":
			hdr.RCode, special = dnsmessage.RCodeServerFailure, nil
		}
	}
	b := dnsmessage.NewBuilder(nil, hdr)
	b.StartQuestions()
	b.Question(qu)
	b.StartAnswers()
	cur := name
	for i := 0; i < 5; i++ {
		vals := w.dns[cur]
		if isSpecial && cur == name {
			vals = special
		}
		if keys := w.ech[cur]; keys != nil && qu.Type == dnsmessage.TypeHTTPS {
			b.HTTPSResource(dnsmessage.ResourceHeader{Name: qu.Name, Class: dnsmessage.ClassINET, TTL: 300}, dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
				Priority: 1, Target: dnsmessage.MustNewName("."), Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamECH, Value: keys}}}})
			break
		}
		if qu.Type == dnsmessage.TypePTR {
			for _, v := range vals {
				b.PTRResource(dnsmessage.ResourceHeader{Name: qu.Name, Class: dnsmessage.ClassINET, TTL: 30}, dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(v + ".")})
			}
			break
		}
		if len(vals) == 1 && !strings.ContainsAny(vals[0][:1], "0123456789") {
			b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(cur + "."), Class: dnsmessage.ClassINET, TTL: 30},
				dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(vals[0] + ".")})
			cur = vals[0]
			continue
		}
		for _, v := range vals {
			ip := netip.MustParseAddr(v)
			if ip.Is4() && qu.Type == dnsmessage.TypeA {
				b.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(cur + "."), Class: dnsmessage.ClassINET, TTL: 30}, dnsmessage.AResource{A: ip.As4()})
			}
		}
		break
	}
	out, _ := b.Finish()
	return out
}

func (w *world) DialDirect(_ context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	if w.onDial != nil {
		w.onDial()
	}
	return w.serve("direct", network, dst), nil
}

func (w *world) App(_ string, src, _ netip.AddrPort) config.App {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.apps[src.Port()]
}

type fakeTunnel struct {
	w   *world
	id  string
	dns []netip.Addr
	v6  bool
}

func (t *fakeTunnel) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	t.w.mu.Lock()
	down := t.w.down[t.id]
	t.w.mu.Unlock()
	if t.w.onTunnel != nil {
		t.w.onTunnel()
	}
	if down {
		return nil, errors.New("handshake did not complete")
	}
	return t.w.serve(t.id, network, netip.MustParseAddrPort(address)), nil
}
func (t *fakeTunnel) Has(dst netip.Addr) bool { return dst.Unmap().Is4() || t.v6 }
func (t *fakeTunnel) DNS() []netip.Addr       { return t.dns }

type rig struct {
	w    *world
	e    *Engine
	tnet *netstack.Net
}

func newRig(t *testing.T, pols []config.Policy) *rig {
	t.Helper()
	return newRigWith(t, pols, nil)
}

func newRigWith(t *testing.T, pols []config.Policy, set func(*config.Config)) *rig {
	t.Helper()
	w := &world{apps: map[uint16]config.App{}, down: map[string]bool{}, dns: map[string][]string{
		"video.example":    {"edge.cdn.example"},
		"edge.cdn.example": {"203.0.113.10", "203.0.113.11"},
		"plain.example":    {"198.51.100.20"},
		"ads.example":      {"198.51.100.66"},
	}}
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "tokyo", Type: config.TypeWireGuard, Enabled: true}, {ID: "nyc", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = pols
	if set != nil {
		set(c)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(w)
	e.DialTimeout = 2 * time.Second
	e.Set(decide.New(c, nil), map[string]Tunnel{
		"tokyo": &fakeTunnel{w: w, id: "tokyo", dns: []netip.Addr{netip.MustParseAddr("10.64.0.1")}},
		"nyc":   &fakeTunnel{w: w, id: "nyc"},
	})
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.2")}, []netip.Addr{netip.MustParseAddr("192.168.1.1")}, 1420)
	if err != nil {
		t.Fatal(err)
	}
	st, err := capture.New(endless(dev), e, capture.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &rig{w, e, tnet}
}

// endlessDevice is netstack's device without its Close, which closes a
// channel that the stack's own goroutines may still send a packet to: a data
// race, or a panic that ends every test. The device stays, and is read to
// nowhere, until the test program ends.
type endlessDevice struct {
	tun.Device
	packets chan []byte
	once    sync.Once
	closed  chan struct{}
}

func endless(dev tun.Device) *endlessDevice {
	d := &endlessDevice{Device: dev, packets: make(chan []byte), closed: make(chan struct{})}
	go func() {
		buf, sizes := [][]byte{make([]byte, 2048)}, []int{0}
		for {
			if _, err := dev.Read(buf, sizes, 0); err != nil {
				return
			}
			select {
			case d.packets <- bytes.Clone(buf[0][:sizes[0]]):
			case <-d.closed:
			}
		}
	}()
	return d
}

func (d *endlessDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-d.packets:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-d.closed:
		return 0, os.ErrClosed
	}
}

func (d *endlessDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

// get opens a TCP connection and returns what the far side said.
func (r *rig) get(t *testing.T, dst string) (string, error) {
	t.Helper()
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(dst))
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	return string(b), err
}

// lookup resolves through the captured path, like a program using the
// system resolver (192.168.1.1 here).
func (r *rig) lookup(t *testing.T, name string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := r.tnet.LookupContextHost(ctx, name)
	if err != nil {
		t.Fatalf("lookup %s: %v", name, err)
	}
	return addrs
}

// newest returns the seq of the newest record so far. Take it before
// the step whose record a test wants, and pass it to last.
func newest(e *Engine) uint64 {
	e.rmu.Lock()
	defer e.rmu.Unlock()
	return e.rseq
}

// last returns the first record written after since (from newest)
// for key: a connection's destination ("203.0.113.1:443"), or the name
// of a lookup. A refusal reaches the program before its record is
// written, so the record may not be there yet, and an earlier step's
// refusal may be written after since was taken: wait for the record
// of this destination, never return an older or another one.
func last(t *testing.T, e *Engine, since uint64, key string) Record {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, r := range e.Records() {
			if r.seq > since && (r.Dst == key || r.Lookup && r.Name == key) {
				return r
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no record for %s after #%d", key, since)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDomainPolicyEndToEnd(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.cdn.example", "drop:ads.example"}},
	})
	// The name is not in the policy, its CNAME target is.
	addrs := r.lookup(t, "video.example")
	if len(addrs) != 2 || addrs[0] != "203.0.113.10" {
		t.Fatalf("addresses: %v", addrs)
	}
	// The first lookup itself went direct: the asked name matches no rule
	// and what it is an alias of was not known (TestAliasLookups).
	since := newest(r.e)
	got, err := r.get(t, "203.0.113.11:443")
	if err != nil || got != "tokyo:203.0.113.11:443" {
		t.Fatalf("policy address: %q %v", got, err)
	}
	rec := last(t, r.e, since, "203.0.113.11:443")
	if rec.Name != "video.example" || rec.Via != "tokyo" || rec.Verdict.Rule != "**.cdn.example" {
		t.Fatalf("record: %+v", rec)
	}

	// A name inside the policy resolves through the tunnel, at the
	// tunnel's resolver.
	r.lookup(t, "edge.cdn.example")
	r.w.mu.Lock()
	asked := append([]string(nil), r.w.asked...)
	r.w.mu.Unlock()
	var viaTunnel bool
	for _, a := range asked {
		if a == "tokyo edge.cdn.example" {
			viaTunnel = true
		}
		if a == "direct edge.cdn.example" {
			t.Errorf("lookup went the wrong way: %s", a)
		}
	}
	if !viaTunnel {
		t.Errorf("policy name was not resolved through the tunnel: %v", asked)
	}
	// ...at the resolver the tunnel's server announced, never at the
	// system's resolver through the tunnel (no lookup leaves outside it).
	r.w.mu.Lock()
	at := append([]string(nil), r.w.askedAt...)
	r.w.mu.Unlock()
	for _, a := range at {
		if strings.HasPrefix(a, "tokyo ") && a != "tokyo 10.64.0.1" {
			t.Errorf("tunnel lookup went to %s, not the announced resolver", a)
		}
	}
	if !slices.Contains(at, "tokyo 10.64.0.1") {
		t.Errorf("the announced resolver was not asked: %v", at)
	}

	// Unrelated destination: direct.
	r.lookup(t, "plain.example")
	if got, err := r.get(t, "198.51.100.20:80"); err != nil || got != "direct:198.51.100.20:80" {
		t.Fatalf("plain: %q %v", got, err)
	}
	// Never looked up: direct, matched by address only.
	if got, err := r.get(t, "192.0.2.1:22"); err != nil || got != "direct:192.0.2.1:22" {
		t.Fatalf("unknown: %q %v", got, err)
	}

	// drop: the name resolves, the connection is refused at once.
	if a := r.lookup(t, "ads.example"); len(a) != 1 {
		t.Fatalf("dropped name must still resolve: %v", a)
	}
	since = newest(r.e)
	start := time.Now()
	if got, err := r.get(t, "198.51.100.66:443"); err == nil {
		t.Fatalf("dropped destination answered %q", got)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("drop was a timeout, not a refusal")
	}
	// The refusal's record (and its count) follows the refusal.
	if rec := last(t, r.e, since, "198.51.100.66:443"); rec.Via != "block" {
		t.Fatalf("drop record: %+v", rec)
	}
	st := r.e.Stats()
	if st.Tunnel != 1 || st.Direct != 2 || st.Blocked != 1 || st.DNS < 4 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestFailoverAndKillSwitch(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "strict", Enabled: true, Tunnels: []string{"tokyo", "nyc"}, CIDRs: []string{"203.0.113.0/24"}, KillSwitch: config.Ptr(true)},
		{ID: 2, Name: "loose", Enabled: true, Tunnels: []string{"tokyo"}, CIDRs: []string{"198.51.100.0/24"}},
	})
	if got, _ := r.get(t, "203.0.113.1:443"); got != "tokyo:203.0.113.1:443" {
		t.Fatalf("first tunnel: %q", got)
	}
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	if got, _ := r.get(t, "203.0.113.1:443"); got != "nyc:203.0.113.1:443" {
		t.Fatalf("failover: %q", got)
	}
	// No kill switch: falls back to direct.
	if got, _ := r.get(t, "198.51.100.1:443"); got != "direct:198.51.100.1:443" {
		t.Fatalf("fallback: %q", got)
	}
	r.w.mu.Lock()
	r.w.down["nyc"] = true
	r.w.mu.Unlock()
	since := newest(r.e)
	if got, err := r.get(t, "203.0.113.1:443"); err == nil {
		t.Fatalf("kill switch let the connection out: %q", got)
	}
	if rec := last(t, r.e, since, "203.0.113.1:443"); rec.Error == "" || rec.Via != "block" {
		t.Fatalf("record: %+v", rec)
	}
	// IPv6 destination, tunnels without IPv6, kill switch off: direct.
	// (The rig's device has no IPv6 address, so this is checked on the
	// plan alone.)
	rt := r.e.plan(decide.Flow{Dst: netip.MustParseAddr("2001:db8::1")})
	if rt.via != "direct" {
		t.Fatalf("unmatched v6: %+v", rt)
	}
}

// A policy from another device whose tunnel is not on this one refuses its
// connections, though it has no kill switch and another level has a tunnel.
func TestMissingTunnelNeverGoesDirect(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "gone", Enabled: true, CIDRs: []string{"203.0.113.0/24"},
			Missing: []config.Missing{{Kind: config.MissingTunnel, ID: "work", Name: "Work"}}},
		{ID: 2, Name: "one left", Enabled: true, Tunnels: []string{"tokyo"}, CIDRs: []string{"198.51.100.0/24"},
			Missing: []config.Missing{{Kind: config.MissingTunnel, ID: "work", Name: "Work"}}},
	})
	since := newest(r.e)
	if got, err := r.get(t, "203.0.113.1:443"); err == nil {
		t.Fatalf("no tunnel here: %q", got)
	}
	if rec := last(t, r.e, since, "203.0.113.1:443"); rec.Via != "block" {
		t.Fatalf("record: %+v", rec)
	}
	if got, _ := r.get(t, "198.51.100.1:443"); got != "tokyo:198.51.100.1:443" {
		t.Fatalf("the tunnel that is here: %q", got)
	}
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	if got, err := r.get(t, "198.51.100.1:443"); err == nil {
		t.Fatalf("the tunnel that is here is down: %q", got)
	}
}

// appWorld names the app by destination, standing in for the platform's
// socket-owner lookup.
type appWorld struct {
	*world
	byDst map[string]config.App
}

func (w appWorld) App(_ string, _, dst netip.AddrPort) config.App { return w.byDst[dst.String()] }

func TestAppPolicies(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "games direct", Enabled: true, Action: config.ActionDirect, Apps: []string{"name:steam*"}},
		{ID: 2, Name: "browser", Enabled: true, Tunnels: []string{"nyc"}, Apps: []string{"/Applications/Safari.app"}},
		{ID: 3, Name: "no telemetry", Enabled: true, Action: config.ActionBlock, Apps: []string{"name:telemetryd"}},
		{ID: 4, Name: "everything", Enabled: true, Tunnels: []string{"tokyo"}, CIDRs: []string{"0.0.0.0/0"}},
	})
	r.e.plat = appWorld{r.w, map[string]config.App{
		"192.0.2.1:443": {Path: "/Users/a/Library/Steam/steam_osx"},
		"192.0.2.2:443": {Path: "/Applications/Safari.app/Contents/MacOS/Safari"},
		"192.0.2.3:443": {Path: "/usr/libexec/telemetryd"},
		"192.0.2.4:443": {Path: "/usr/bin/ssh"},
	}}
	for dst, want := range map[string]string{
		"192.0.2.1:443": "direct:192.0.2.1:443",
		"192.0.2.2:443": "nyc:192.0.2.2:443",
		"192.0.2.4:443": "tokyo:192.0.2.4:443",
		"192.0.2.5:443": "tokyo:192.0.2.5:443", // unknown app
	} {
		if got, err := r.get(t, dst); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", dst, got, err, want)
		}
	}
	if got, err := r.get(t, "192.0.2.3:443"); err == nil {
		t.Errorf("blocked app connected: %q", got)
	}
}

func TestUDPRelay(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "quic", Enabled: true, Tunnels: []string{"tokyo"}, CIDRs: []string{"203.0.113.0/24"}},
		{ID: 2, Name: "blocked", Enabled: true, Action: config.ActionBlock, CIDRs: []string{"198.51.100.0/24"}},
	})
	ask := func(dst string) (string, error) {
		c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(dst))
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := c.Write([]byte("hi")); err != nil {
			return "", err
		}
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		return string(buf[:n]), err
	}
	if got, err := ask("203.0.113.9:443"); err != nil || got != "tokyo:hi" {
		t.Fatalf("tunnel udp: %q %v", got, err)
	}
	if got, err := ask("192.0.2.9:443"); err != nil || got != "direct:hi" {
		t.Fatalf("direct udp: %q %v", got, err)
	}
	if got, err := ask("198.51.100.9:443"); err == nil {
		t.Fatalf("blocked udp answered %q", got)
	}
}

type flakyUDPConn struct {
	net.Conn
	maxWrite int
}

func (c *flakyUDPConn) Write(p []byte) (int, error) {
	if c.maxWrite > 0 && len(p) > c.maxWrite {
		return 0, errors.New("write udp: message too long")
	}
	return c.Conn.Write(p)
}

func TestUDPRelaySurvivesOversizedDatagram(t *testing.T) {
	e := New(nil)
	e.UDPIdle = 2 * time.Second
	appSide, engIn := net.Pipe()
	engOutRaw, srvSide := net.Pipe()
	engOut := &flakyUDPConn{Conn: engOutRaw, maxWrite: 10}
	defer appSide.Close()
	defer srvSide.Close()

	done := make(chan struct{})
	go func() {
		e.relayUDP(engIn, engOut)
		close(done)
	}()

	// Send an oversized datagram (dropped by engOut with "message too long"),
	// followed by a normal datagram: the session must stay alive.
	if _, err := appSide.Write([]byte("0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if _, err := appSide.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	srvSide.SetReadDeadline(time.Now().Add(time.Second))
	n, err := srvSide.Read(buf)
	if err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("after oversized write: got %q, %v; want \"ok\"", buf[:n], err)
	}
	// Reply back through the same session.
	if _, err := srvSide.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	appSide.SetReadDeadline(time.Now().Add(time.Second))
	n, err = appSide.Read(buf)
	if err != nil || string(buf[:n]) != "reply" {
		t.Fatalf("reply: got %q, %v; want \"reply\"", buf[:n], err)
	}
	appSide.Close()
	srvSide.Close()
	<-done
}

func TestUDPRelaySurvivesOneWayTraffic(t *testing.T) {
	// The gap between datagrams is a tenth of UDPIdle, so a late timer
	// wake or a descheduled goroutine (Windows CI) has 270 ms of slack
	// before the flow could rightly idle out. The test runs on time, not
	// a count, so a stall cannot shorten what it covers: the server ->
	// app direction stays silent for more than twice UDPIdle.
	const (
		idle = 300 * time.Millisecond
		gap  = idle / 10
	)
	e := New(nil)
	e.UDPIdle = idle
	appSide, engIn := net.Pipe()
	engOut, srvSide := net.Pipe()
	defer appSide.Close()
	defer srvSide.Close()

	done := make(chan struct{})
	go func() {
		e.relayUDP(engIn, engOut)
		close(done)
	}()

	// Send only from app -> server for longer than UDPIdle: the quiet
	// server -> app direction must not tear down the flow.
	buf := make([]byte, 16)
	start := time.Now()
	last := start
	for i := 0; time.Since(start) < 2*idle+gap; i++ {
		time.Sleep(gap)
		if _, err := appSide.Write([]byte("ping")); err != nil {
			t.Fatalf("write %d at %v (%v after the last one): %v", i, time.Since(start), time.Since(last), err)
		}
		srvSide.SetReadDeadline(time.Now().Add(time.Second))
		n, err := srvSide.Read(buf)
		if err != nil || string(buf[:n]) != "ping" {
			t.Fatalf("read %d: %q %v", i, buf[:n], err)
		}
		last = time.Now()
	}
	appSide.Close()
	srvSide.Close()
	<-done
}

func TestNames(t *testing.T) {
	n := newNames(3)
	now := time.Unix(1000, 0)
	n.now = func() time.Time { return now }
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	n.add(a("1.1.1.1"), []string{"one"}, time.Second)
	if got := n.get(a("::ffff:1.1.1.1")); len(got) != 1 || got[0] != "one" {
		t.Fatalf("mapped lookup: %v", got)
	}
	now = now.Add(minNameLife - time.Second)
	if n.get(a("1.1.1.1")) == nil {
		t.Fatal("entry gone before the minimum life")
	}
	now = now.Add(2 * time.Second)
	if n.get(a("1.1.1.1")) != nil {
		t.Fatal("entry outlived its life")
	}
	for i := 0; i < 10; i++ {
		n.add(a(fmt.Sprintf("10.0.0.%d", i)), []string{"x"}, time.Hour)
	}
	if len(n.m) > 3 {
		t.Fatalf("map grew to %d", len(n.m))
	}
}

// With the kill switch on, IPv6 traffic of a policy does not leave
// beside a tunnel that only carries IPv4.
func TestKillSwitchCoversIPv6(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "strict", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: config.Ptr(true),
			CIDRs: []string{"203.0.113.0/24", "2001:db8::/32"}},
	})
	dst := netip.MustParseAddr("2001:db8::1")
	rt := r.e.plan(decide.Flow{Dst: dst})
	if len(rt.tuns) != 0 || rt.thenDirect {
		t.Fatalf("plan: tunnels %d, direct fallback %v, want none and false", len(rt.tuns), rt.thenDirect)
	}
	if _, _, _, err := r.e.dial(context.Background(), rt, "tcp", netip.AddrPortFrom(dst, 443)); !errors.Is(err, errKill) || !strings.Contains(err.Error(), "has no IPv6 address") {
		t.Fatalf("got %v, want the kill switch to refuse it", err)
	}
}

// With the kill switch on and the tunnel down, a name of the policy is
// not looked up anywhere else: no lookup leaves outside the tunnel.
func TestKillSwitchKeepsLookupsInside(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "strict", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: config.Ptr(true), Domains: []string{"**.cdn.example"}},
	})
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if addrs, err := r.tnet.LookupContextHost(ctx, "edge.cdn.example"); err == nil {
		t.Fatalf("a policy name resolved with its tunnel down: %v", addrs)
	}
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	for _, a := range r.w.asked {
		if strings.HasSuffix(a, " edge.cdn.example") {
			t.Errorf("the name was asked %s", a)
		}
	}
}

// A policy's own DNS server is asked through the tunnel instead of the
// one the tunnel's server announced.
func TestLeakDNSServer(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.cdn.example"},
			Leak: config.Leak{DNSServer: "10.64.0.99"}},
	})
	r.lookup(t, "edge.cdn.example")
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	if !slices.Contains(r.w.askedAt, "tokyo 10.64.0.99") || slices.Contains(r.w.askedAt, "tokyo 10.64.0.1") {
		t.Errorf("asked: %v", r.w.askedAt)
	}
}

// tcpLookup sends one A query over TCP to dst and returns the answer's
// result code and addresses.
func tcpLookup(t *testing.T, r *rig, dst, name string) (dnsmessage.RCode, []netip.Addr) {
	t.Helper()
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(dst))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	if _, err := c.Write(append([]byte{0, byte(len(q))}, q...)); err != nil {
		t.Fatal(err)
	}
	var n [2]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, int(n[0])<<8|int(n[1]))
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		t.Fatal(err)
	}
	if h.ID != 7 {
		t.Fatalf("id %d", h.ID)
	}
	a, _ := parseAnswer(resp)
	return h.RCode, a.addrs
}

func TestDNSOverTCP(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.cdn.example"}},
	})
	// To any address: answered by the device, through the tunnel for a
	// tunnelled name, over TCP all the way.
	rc, addrs := tcpLookup(t, r, "8.8.8.8:53", "edge.cdn.example")
	if rc != dnsmessage.RCodeSuccess || len(addrs) != 2 {
		t.Fatalf("rcode %v addrs %v", rc, addrs)
	}
	rc, addrs = tcpLookup(t, r, "8.8.8.8:53", "plain.example")
	if rc != dnsmessage.RCodeSuccess || len(addrs) != 1 {
		t.Fatalf("rcode %v addrs %v", rc, addrs)
	}
	// Both lookups are in the activity list, with where they went and
	// the answers; they are not counted as connections.
	var looked []Record
	for _, rec := range r.e.Records() {
		if rec.Lookup {
			looked = append(looked, rec)
		}
	}
	if len(looked) != 2 || looked[0].Name != "edge.cdn.example" || looked[0].Via != "tokyo" || len(looked[0].Answers) != 2 ||
		looked[1].Name != "plain.example" || looked[1].Via != "direct" || len(looked[1].Answers) != 1 {
		t.Errorf("lookups %+v", looked)
	}
	if st := r.e.Stats(); st.Direct+st.Tunnel+st.Blocked+st.Failed != 0 || st.DNS != 2 {
		t.Errorf("stats %+v", st)
	}
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	if !slices.Contains(r.w.askedAt, "tokyo tcp 10.64.0.1") || !slices.Contains(r.w.askedAt, "direct tcp 8.8.8.8") {
		t.Errorf("asked: %v", r.w.askedAt)
	}
}

func TestEncryptedDNSNames(t *testing.T) {
	pols := []config.Policy{{ID: 1, Name: "video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.cdn.example"}}}
	r := newRig(t, pols)
	// Canary names: on by default.
	if rc, _ := tcpLookup(t, r, "8.8.8.8:53", "use-application-dns.net"); rc != dnsmessage.RCodeNameError {
		t.Errorf("canary rcode %v", rc)
	}
	since := newest(r.e)
	if rc, _ := tcpLookup(t, r, "8.8.8.8:53", "mask.icloud.com"); rc != dnsmessage.RCodeNameError {
		t.Errorf("relay canary rcode %v", rc)
	}
	if got := last(t, r.e, since, "mask.icloud.com"); got.Via != "block" || got.Verdict.Rule != "dns:canary" {
		t.Errorf("record %+v", got)
	}
	// DoH names resolve unless DoH is refused for every app.
	r.w.dns["dns.google"] = []string{"8.8.4.4"}
	if rc, _ := tcpLookup(t, r, "8.8.8.8:53", "dns.google"); rc != dnsmessage.RCodeSuccess {
		t.Errorf("doh name rcode %v", rc)
	}

	off := false
	r = newRigWith(t, pols, func(c *config.Config) { c.BlockDoH = config.BlockAlways; c.DoHCanary = &off })
	r.w.dns["dns.google"] = []string{"8.8.4.4"}
	r.w.dns["use-application-dns.net"] = []string{"192.0.2.1"}
	if rc, _ := tcpLookup(t, r, "8.8.8.8:53", "dns.google"); rc != dnsmessage.RCodeNameError {
		t.Errorf("doh name rcode %v", rc)
	}
	if rc, _ := tcpLookup(t, r, "8.8.8.8:53", "use-application-dns.net"); rc != dnsmessage.RCodeSuccess {
		t.Errorf("canary off rcode %v", rc)
	}
	// And the connection itself is refused for every app.
	since = newest(r.e)
	if _, err := r.get(t, "8.8.4.4:443"); err == nil {
		t.Error("DoH connection was carried")
	}
	if got := last(t, r.e, since, "8.8.4.4:443"); got.Verdict.Rule != "dns:doh" {
		t.Errorf("record %+v", got)
	}
}

func TestOtherDNS(t *testing.T) {
	pols := []config.Policy{{ID: 1, Name: "video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.cdn.example"}}}
	r := newRigWith(t, pols, func(c *config.Config) { c.OtherDNS = "nyc" })
	// A name no policy takes: asked through the chosen tunnel.
	if rc, addrs := tcpLookup(t, r, "8.8.8.8:53", "plain.example"); rc != dnsmessage.RCodeSuccess || len(addrs) != 1 {
		t.Fatalf("rcode %v addrs %v", rc, addrs)
	}
	// A policy's name: through the policy's tunnel, as before.
	if rc, _ := tcpLookup(t, r, "8.8.8.8:53", "edge.cdn.example"); rc != dnsmessage.RCodeSuccess {
		t.Fatalf("rcode %v", rc)
	}
	var vias []string
	for _, rec := range r.e.Records() {
		if rec.Lookup {
			vias = append(vias, rec.Name+" "+rec.Via)
		}
	}
	if !slices.Equal(vias, []string{"plain.example nyc", "edge.cdn.example tokyo"}) {
		t.Errorf("lookups went %v", vias)
	}
	r.w.mu.Lock()
	asked := slices.Clone(r.w.askedAt)
	r.w.mu.Unlock()
	if slices.Contains(asked, "direct tcp 8.8.8.8") {
		t.Errorf("asked directly: %v", asked)
	}
}

// At a saved router the router asks for the names no policy takes only in
// connected mode: alone, the policies keep their own tunnels there, and
// these lookups with them.
func TestOtherDNSAtRouter(t *testing.T) {
	for mode, want := range map[string]string{config.ModeIsolated: "nyc", config.ModeConnected: "direct"} {
		t.Run(mode, func(t *testing.T) {
			pols := []config.Policy{{ID: 1, Name: "video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.cdn.example"}}}
			r := newRigWith(t, pols, func(c *config.Config) { c.Mode, c.OtherDNS = mode, "nyc" })
			r.e.SetHome("home", nil)
			if rc, _ := tcpLookup(t, r, "8.8.8.8:53", "plain.example"); rc != dnsmessage.RCodeSuccess {
				t.Fatalf("rcode %v", rc)
			}
			recs := r.e.Records()
			if last := recs[len(recs)-1]; !last.Lookup || last.Via != want {
				t.Errorf("lookup went %q, want %q", last.Via, want)
			}
		})
	}
}

// A pause sends everything directly, lookups too; KeepKill leaves kill
// switch policies alone; a pause with an end ends by itself.
func TestPause(t *testing.T) {
	pols := []config.Policy{
		{ID: 1, Name: "video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.cdn.example"}},
		{ID: 2, Name: "safe", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.safe.example"}, KillSwitch: config.Ptr(true)},
	}
	pols = append([]config.Policy{
		{ID: 3, Name: "ads", Enabled: true, Domains: []string{"ads.safe.example"}, Action: config.ActionBlock},
	}, pols...)
	pols[2].Domains = append(pols[2].Domains, "drop:bad.safe.example")
	r := newRigWith(t, pols, func(c *config.Config) { c.OtherDNS = "nyc" })
	via := func(name string) string {
		rt := r.e.plan(decide.Flow{Names: []string{name}})
		if rt.via == "" && len(rt.tuns) > 0 {
			return rt.tuns[0].id
		}
		return rt.via
	}
	if got := via("a.cdn.example"); got != "tokyo" {
		t.Fatalf("not paused: via %q", got)
	}
	r.e.SetPause(Pause{On: true})
	if got := via("a.cdn.example"); got != "direct" {
		t.Errorf("paused: via %q, want direct", got)
	}
	if got := via("a.safe.example"); got != "direct" {
		t.Errorf("paused, kill switch policy: via %q, want direct", got)
	}
	if rc, _ := tcpLookup(t, r, "8.8.8.8:53", "plain.example"); rc != dnsmessage.RCodeSuccess {
		t.Fatalf("rcode %v", rc)
	}
	recs := r.e.Records()
	if last := recs[len(recs)-1]; !last.Lookup || last.Via != "direct" {
		t.Errorf("paused lookup went %q, want direct (not other_dns)", last.Via)
	}
	r.e.SetPause(Pause{On: true, KeepKill: true})
	if got := via("a.safe.example"); got != "tokyo" {
		t.Errorf("paused keeping kill switch: via %q, want tokyo", got)
	}
	if got := via("a.cdn.example"); got != "direct" {
		t.Errorf("paused keeping kill switch, other policy: via %q", got)
	}
	// What the kill switch policy blocks stays blocked; a paused policy that
	// blocks lets go, and the kill switch policy behind it takes over.
	if got := via("bad.safe.example"); got != "block" {
		t.Errorf("paused keeping kill switch, its drop: rule: via %q, want block", got)
	}
	if got := via("ads.safe.example"); got != "tokyo" {
		t.Errorf("paused keeping kill switch, paused block before it: via %q, want tokyo", got)
	}
	r.e.SetPause(Pause{On: true})
	for _, name := range []string{"bad.safe.example", "ads.safe.example"} {
		if got := via(name); got != "direct" {
			t.Errorf("paused, %s: via %q, want direct", name, got)
		}
	}
	r.e.SetPause(Pause{On: true, Until: time.Now().Add(-time.Second)})
	if _, on := r.e.Paused(); on {
		t.Error("a pause that ended still holds")
	}
	if got := via("a.cdn.example"); got != "tokyo" {
		t.Errorf("after the pause: via %q", got)
	}
}

// An attempt the program gave up on while the outside connection was
// opened (Happy Eyeballs cancels the slower attempts) is listed as
// abandoned, not counted as a failure.
func TestAbandonedAttempt(t *testing.T) {
	r := newRig(t, []config.Policy{{ID: 1, Name: "video", Enabled: true, Tunnels: []string{"tokyo"}, CIDRs: []string{"203.0.113.0/24"}}})
	before := r.e.Stats()
	since := newest(r.e)
	r.e.TCP(netip.MustParseAddrPort("10.0.0.2:50000"), netip.MustParseAddrPort("203.0.113.9:443"),
		func() (net.Conn, error) {
			return nil, fmt.Errorf("%w (accept: connection was refused)", capture.ErrAbandoned)
		},
		func() { t.Error("rejected") })
	rec := last(t, r.e, since, "203.0.113.9:443")
	if !rec.Abandoned || rec.Error != "" || rec.Via != "tokyo" {
		t.Errorf("record %+v", rec)
	}
	if after := r.e.Stats(); after != before {
		t.Errorf("counted: %+v -> %+v", before, after)
	}
}

// linkWorld is a platform that knows the network it is connected to.
type linkWorld struct {
	appWorld
	net netip.Prefix
}

func (w linkWorld) OnLink(a netip.Addr) bool { return w.net.Contains(a) }

// nearWorld is a platform that brings the network's own addresses here too
// (Linux, Android).
type nearWorld struct {
	*world
	net netip.Prefix
}

func (w nearWorld) OnNetwork(a netip.Addr) bool { return w.net.Contains(a) }

// narrow is a WireGuard tunnel whose AllowedIPs leave out private addresses.
type narrow struct{ *fakeTunnel }

func (narrow) Carries(a netip.Addr) bool { return !a.IsPrivate() }

// A policy that takes all traffic takes the private networks at the other
// end of its tunnel, and leaves alone the one the device is on.
func TestAllTrafficPrivate(t *testing.T) {
	const here, home, web = "192.168.1.9:80", "192.168.50.9:80", "192.0.2.2:443"
	for name, tc := range map[string]struct {
		kill   bool
		set    func(*rig)
		home   string // "": refused
		web    string
		reason string
	}{
		"carried":      {false, nil, "tokyo:" + home, "tokyo:" + web, ""},
		"kill switch":  {true, nil, "tokyo:" + home, "tokyo:" + web, ""},
		"not answered": {false, func(r *rig) { r.w.down["tokyo"] = true }, "", "direct:" + web, "handshake did not complete"},
		"not in AllowedIPs": {false, func(r *rig) {
			r.e.Set(r.e.dec, map[string]Tunnel{"tokyo": narrow{&fakeTunnel{w: r.w, id: "tokyo"}}})
		}, "", "tokyo:" + web, "AllowedIPs"},
		"comes out elsewhere": {false, func(r *rig) {
			r.e.SetHealth(map[string]Health{"tokyo": {Of: r.e.tunnels["tokyo"], Country: "US"}}, nil)
		}, "", "direct:" + web, "comes out in US"},
		"no tunnel":              {false, func(r *rig) { r.e.Set(r.e.dec, nil) }, "direct:" + home, "direct:" + web, ""},
		"no tunnel, kill switch": {true, func(r *rig) { r.e.Set(r.e.dec, nil) }, "", "", "kill switch"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, []config.Policy{{ID: 1, Name: "all", Enabled: true, Tunnels: []string{"tokyo"}, AllTraffic: true, KillSwitch: &tc.kill, Country: "JP"}})
			r.e.plat = nearWorld{r.w, netip.MustParsePrefix("192.168.1.0/24")}
			if tc.set != nil {
				tc.set(r)
			}
			since := newest(r.e)
			for dst, want := range map[string]string{here: "direct:" + here, home: tc.home, web: tc.web} {
				if got, err := r.get(t, dst); got != want || (err == nil) != (want != "") {
					t.Errorf("%s: %q %v, want %q", dst, got, err, want)
				}
			}
			if tc.reason != "" {
				if rec := last(t, r.e, since, home); !strings.Contains(rec.Error, tc.reason) || rec.Via != "block" {
					t.Errorf("record %+v, want %q", rec, tc.reason)
				}
			}
			if f := r.e.use["tokyo"].Failed; name != "not answered" && !f.IsZero() {
				t.Error("the tunnel counts as failing")
			}
		})
	}
}

// The router is the network's resolver, so its address comes through
// the capture: an app with a policy must still reach the router's own
// pages directly, as it reaches every other device at home.
func TestLocalNetworkIsDirect(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "browser", Enabled: true, Tunnels: []string{"nyc"}, Apps: []string{"/Applications/Safari.app"}},
		{ID: 2, Name: "no telemetry", Enabled: true, Action: config.ActionBlock, Apps: []string{"name:telemetryd"}},
		{ID: 3, Name: "everything", Enabled: true, Tunnels: []string{"tokyo"}, CIDRs: []string{"0.0.0.0/0"}},
	})
	safari := config.App{Path: "/Applications/Safari.app/Contents/MacOS/Safari"}
	r.e.plat = linkWorld{appWorld{r.w, map[string]config.App{
		"192.168.1.1:80":  safari,
		"192.168.1.9:80":  {Path: "/usr/libexec/telemetryd"},
		"192.168.2.1:80":  safari,
		"192.0.2.2:443":   safari,
		"192.168.1.1:443": {Path: "/usr/bin/curl"},
	}}, netip.MustParsePrefix("192.168.1.0/24")}
	for dst, want := range map[string]string{
		"192.168.1.1:80":  "direct:192.168.1.1:80",  // the router, from an app with a tunnel policy
		"192.168.1.9:80":  "direct:192.168.1.9:80",  // from a blocked app
		"192.168.1.1:443": "direct:192.168.1.1:443", // the address policy does not take it either
		"192.168.2.1:80":  "nyc:192.168.2.1:80",     // another private network is not this one
		"192.0.2.2:443":   "nyc:192.0.2.2:443",
	} {
		if got, err := r.get(t, dst); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", dst, got, err, want)
		}
	}
	since := newest(r.e)
	if _, err := r.get(t, "192.168.1.1:80"); err != nil {
		t.Fatal(err)
	}
	if rec := last(t, r.e, since, "192.168.1.1:80"); rec.Verdict.PolicyName != LocalName || rec.Via != "direct" {
		t.Errorf("record: %+v", rec)
	}
	// Lookups still go where the policies send them.
	r.lookup(t, "plain.example")
}

// A datagram larger than UDP allows must fail with an error that
// isDatagramWriteErr knows, on every OS the helper runs on (Windows
// returns WSAEMSGSIZE, not syscall.EMSGSIZE).
func TestOversizedUDPWriteIsDatagramErr(t *testing.T) {
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialUDP("udp4", nil, ln.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Write(make([]byte, 70000)) // over the 65,507-byte IPv4 UDP limit
	if err == nil {
		t.Fatal("70000-byte UDP write succeeded; want an error")
	}
	if !isDatagramWriteErr(err) {
		t.Fatalf("isDatagramWriteErr(%v) = false; want true (%#v)", err, err)
	}
}

// A policy's own choice about encrypted DNS counts for its app's
// lookups, and only while the policy runs where the device is.
func TestEncryptedDNSNamesPerPolicy(t *testing.T) {
	no := config.Ptr(false)
	r := newRigWith(t, []config.Policy{{ID: 1, Name: "browser", Enabled: true, Action: config.ActionDirect, Apps: []string{"name:Browser"},
		Leak: config.Leak{DoHCanary: no, BlockDoH: no, OwnDoH: true}}}, func(c *config.Config) {
		c.BlockDoH = config.BlockAlways
		c.Routers = []config.Router{{Key: "k", Name: "Home"}}
		c.ProfileSwitches, c.DefaultProfile = true, 1
		c.Profiles = []config.Profile{{ID: 1, Name: "Away", Policies: []int{1}}, {ID: 2, Name: "Home", Routers: []string{"k"}, Policies: []int{}}}
	})
	r.e.plat = appWorld{r.w, map[string]config.App{
		"8.8.8.8:53": {Path: "/Applications/Browser.app/Contents/MacOS/Browser"},
		"9.9.9.9:53": {Path: "/usr/bin/curl"},
	}}
	names := []string{"use-application-dns.net", "dns.google"}
	for _, n := range names {
		r.w.dns[n] = []string{"192.0.2.1"}
	}
	check := func(where, server string, want dnsmessage.RCode) {
		t.Helper()
		for _, n := range names {
			if rc, _ := tcpLookup(t, r, server, n); rc != want {
				t.Errorf("%s, %s from %s: %v, want %v", where, n, server, rc, want)
			}
		}
	}
	check("away", "8.8.8.8:53", dnsmessage.RCodeSuccess)
	check("away", "9.9.9.9:53", dnsmessage.RCodeNameError)
	r.e.SetHome("k", nil)
	check("home", "8.8.8.8:53", dnsmessage.RCodeNameError)
}
