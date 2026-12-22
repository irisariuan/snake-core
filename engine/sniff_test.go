package engine

import (
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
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
	f, err := os.ReadFile("../sni/testdata/quic_initials.txt")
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

// Where IPv6 leads nowhere, its connections are refused as before, so a
// program takes IPv4.
func TestServerNameWithoutIPv6(t *testing.T) {
	r := sniffRig(t, true)
	dst := netip.MustParseAddrPort("[2001:db8::7]:443")
	if !r.e.sniffs(config.App{}, "tcp", nil, dst) {
		t.Error("not read")
	}
	r.e.noIPv6.Store(time.Now().Add(time.Minute).UnixNano())
	if r.e.sniffs(config.App{}, "tcp", nil, dst) {
		t.Error("answered though IPv6 does not work")
	}
	if !r.e.sniffs(config.App{}, "tcp", nil, netip.MustParseAddrPort("203.0.113.77:443")) {
		t.Error("IPv4 not read")
	}
	r = newRigWith(t, []config.Policy{{ID: 1, Name: "All", Enabled: true, Tunnels: []string{"tokyo"}, AllTraffic: true,
		Leak: config.Leak{IPv6: config.LeakIPv6Block}}}, func(c *config.Config) { c.SniffSNI = true })
	if r.e.sniffs(config.App{}, "tcp", nil, dst) {
		t.Error("answered though the policy blocks IPv6")
	}
}
