package engine

import (
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
)

func sniffRig(t *testing.T, on bool) *rig {
	t.Helper()
	return newRigWith(t, []config.Policy{
		{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example", "netflix.com"}},
		{ID: 2, Name: "Ads", Enabled: true, Action: config.ActionBlock, Domains: []string{"ads.example"}},
		{ID: 3, Name: "CDN", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"edge.cdn.example"}},
	}, func(c *config.Config) { c.SniffSNI = on })
}

// hello connects to dst, begins a TLS connection for name and returns what
// the far side says (the test's far sides say how they were reached).
func (r *rig) hello(t *testing.T, dst, name string) (string, error) {
	t.Helper()
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(dst))
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	go tls.Client(writeOnly{c}, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake()
	b, err := io.ReadAll(c)
	return string(b), err
}

// writeOnly leaves what comes back to the test.
type writeOnly struct{ net.Conn }

func (w writeOnly) Read([]byte) (int, error) { select {} }

func TestSitesByServerName(t *testing.T) {
	const dst = "203.0.113.77:443" // nobody looked it up
	r := sniffRig(t, true)
	since := newest(r.e)
	if got, err := r.hello(t, dst, "www.video.example"); got != "tokyo:"+dst {
		t.Errorf("by its name: %q %v", got, err)
	}
	if rec := last(t, r.e, since, dst); rec.Name != "www.video.example" || rec.Via != "tokyo" || rec.Verdict.PolicyName != "Video" {
		t.Errorf("record: %+v", rec)
	}
	if got, _ := r.hello(t, dst, "other.example"); got != "direct:"+dst {
		t.Errorf("no policy for it: %q", got)
	}
	since = newest(r.e)
	if got, _ := r.hello(t, dst, "ads.example"); got != "" {
		t.Errorf("blocked: %q", got)
	}
	if rec := last(t, r.e, since, dst); rec.Via != "block" || rec.Name != "ads.example" {
		t.Errorf("record: %+v", rec)
	}
	// The name of the lookup stands.
	r.lookup(t, "plain.example")
	if got, _ := r.hello(t, "198.51.100.20:443", "video.example"); got != "direct:198.51.100.20:443" {
		t.Errorf("looked up: %q", got)
	}
	// Another port is not read.
	if got, _ := r.hello(t, "203.0.113.77:8443", "video.example"); got != "direct:203.0.113.77:8443" {
		t.Errorf("another port: %q", got)
	}

	r = sniffRig(t, false)
	if got, _ := r.hello(t, dst, "video.example"); got != "direct:"+dst {
		t.Errorf("switched off: %q", got)
	}
}

// One that waits for the server to speak is let through after a moment.
func TestServerNameNeverSaid(t *testing.T) {
	r := sniffRig(t, true)
	if got, err := r.get(t, "203.0.113.77:443"); got != "direct:203.0.113.77:443" {
		t.Errorf("%q %v", got, err)
	}
}

func TestSitesByServerNameQUIC(t *testing.T) {
	r := sniffRig(t, true)
	ask := func(first string) string {
		c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("203.0.113.77:443"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, first)
		b := make([]byte, 4096)
		n, err := c.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		return string(b[:n])
	}
	if got := ask("hello"); got != "direct:hello" {
		t.Errorf("not QUIC: %q", got)
	}
	initial := quicInitial(t)
	if got := ask(initial); !strings.HasPrefix(got, "tokyo:") || got[len("tokyo:"):] != initial {
		t.Errorf("QUIC: %.20q", got)
	}
}

// quicInitial is the first datagram of a QUIC connection to
// www.netflix.com (package sni has where it is from).
func quicInitial(t *testing.T) string {
	t.Helper()
	f, err := os.ReadFile("../shared/sni/testdata/quic_initials.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(f), "\n") {
		if p := strings.Fields(l); len(p) == 4 && p[0] == "v1" {
			b, err := hex.DecodeString(p[3])
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
	}
	t.Fatal("none")
	return ""
}

// A QUIC connection outlives its flow here (a tunnel that restarts, a
// minute of silence): the program goes on with packets that say no name.
func TestQUICConnectionKeepsItsWay(t *testing.T) {
	r := sniffRig(t, true)
	r.e.UDPIdle = 200 * time.Millisecond
	dst := netip.MustParseAddrPort("203.0.113.77:443")
	short := "\x40" + strings.Repeat("x", 40)
	say := func(c net.Conn, what string) string {
		t.Helper()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, what)
		b := make([]byte, 4096)
		n, err := c.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		via, _, _ := strings.Cut(string(b[:n]), ":")
		return via
	}
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if via := say(c, quicInitial(t)); via != "tokyo" {
		t.Fatalf("begins: %s", via)
	}
	time.Sleep(time.Second) // its flow ends
	since := newest(r.e)
	if via := say(c, short); via != "tokyo" {
		t.Errorf("goes on: %s", via)
	}
	if rec := last(t, r.e, since, dst.String()); rec.Name != "www.netflix.com" {
		t.Errorf("not a new flow: %+v", rec)
	}
	// From another port of its own.
	c2, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if via := say(c2, short); via != "tokyo" {
		t.Errorf("goes on from another port: %s", via)
	}
}

func TestQUICNamesAreBounded(t *testing.T) {
	var s sniffed
	dst := netip.MustParseAddrPort("203.0.113.77:443")
	for i := range 3 * quicNamesMax {
		s.keepQUIC(config.App{}, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 16), byte(i >> 8)}), uint16(i)), dst, "a.example")
	}
	if len(s.quic) > quicNamesMax+1 {
		t.Errorf("%d", len(s.quic))
	}
	if s.quicName(config.App{}, netip.MustParseAddrPort("10.9.9.9:1"), dst, false) == "" {
		t.Error("the latest one is gone")
	}
}

// An IPv6 address that was answered and then closed is refused unanswered
// the next time, so a program takes IPv4.
func TestServerNameTurnedAway(t *testing.T) {
	r := newRigWith(t, []config.Policy{
		{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}, KillSwitch: config.Ptr(true)},
		{ID: 2, Name: "Ads", Enabled: true, Action: config.ActionBlock, Domains: []string{"ads.example"}},
	}, func(c *config.Config) { c.SniffSNI = true })
	name := "video.example"
	try := func(dst string) (answered bool) {
		t.Helper()
		refused := make(chan bool, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.e.tcp(config.App{}, nil, false, netip.MustParseAddrPort(dst), func() (net.Conn, error) {
				answered = true
				a, b := net.Pipe()
				go func() {
					tls.Client(writeOnly{a}, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake()
				}()
				go func() {
					io.Copy(io.Discard, a)
					a.Close()
				}()
				return b, nil
			}, func() { refused <- true })
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("hangs")
		}
		if !answered && len(refused) == 0 {
			t.Error("neither answered nor refused")
		}
		return answered
	}
	const v6 = "[2001:db8::7]:443"
	if !try(v6) {
		t.Fatal("the first one was not read")
	}
	since := newest(r.e)
	if try(v6) {
		t.Error("answered again")
	}
	if rec := last(t, r.e, since, v6); rec.Via != "block" || rec.Name != "" || rec.Verdict.Rule != "" || rec.Verdict.PolicyName != "Video" {
		t.Errorf("record: %+v", rec)
	}
	if !try("[2001:db8::8]:443") {
		t.Error("another address was refused")
	}
	r.e.NetworkChanged()
	if !try(v6) {
		t.Error("not forgotten")
	}
	// A blocked site says nothing about the others at its address.
	const shared = "[2001:db8::9]:443"
	name = "ads.example"
	since = newest(r.e)
	if try(shared); last(t, r.e, since, shared).Verdict.PolicyName != "Ads" {
		t.Error("not blocked")
	}
	name = "fine.example"
	since = newest(r.e)
	if !try(shared) {
		t.Error("a site was refused for another at its address")
	}
	if rec := last(t, r.e, since, shared); rec.Via != "direct" || rec.Name != "fine.example" {
		t.Errorf("record: %+v", rec)
	}
}

func TestNoRouteIPv6(t *testing.T) {
	var s sniffed
	a, b := netip.MustParseAddrPort("[2001:db8::7]:443"), netip.MustParseAddrPort("[2001:db8::8]:443")
	refused := &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	noRoute := &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}
	s.failed(config.App{}, a.Addr(), Record{Via: "direct", Error: refused.Error()}, refused)
	if _, no := s.refused(config.App{}, a, true); !no {
		t.Error("the one that failed is not refused")
	}
	if _, no := s.refused(config.App{}, b, true); no {
		t.Error("one closed server and all of IPv6 is refused")
	}
	s.failed(config.App{}, a.Addr(), Record{Via: "direct", Name: "a.example", Error: noRoute.Error()}, noRoute)
	if rec, no := s.refused(config.App{}, b, true); !no || rec.Name != "" || rec.Error == "" || rec.Dst != b.String() {
		t.Errorf("no IPv6 here: %v %+v", no, rec)
	}
	if _, no := s.refused(config.App{}, b, false); no {
		t.Error("refused though its way is a tunnel")
	}
	v4 := netip.MustParseAddrPort("203.0.113.77:443")
	s.failed(config.App{}, v4.Addr(), Record{Via: "block"}, nil)
	if _, no := s.refused(config.App{}, v4, false); no {
		t.Error("IPv4 is remembered")
	}
}
