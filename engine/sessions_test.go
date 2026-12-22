package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
)

// if:/then:/else: through the captured path: blocked while the site in
// if: is open, through the tunnel otherwise.
func TestConditionalRule(t *testing.T) {
	r := newRig(t, []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"tokyo"},
		Domains: []string{"if:video.example;", "then:drop:ads.example;", "else:route:ads.example"}}})
	ads := r.lookup(t, "ads.example")[0] + ":443"
	if got, err := r.get(t, ads); err != nil || got != "tokyo:"+ads {
		t.Fatalf("nothing open: %q %v", got, err)
	}
	// A datagram conversation stays open until it is closed.
	video := netip.MustParseAddr(r.lookup(t, "video.example")[0])
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(video, 443))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 100)
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(buf); err != nil || string(buf[:n]) != "tokyo:hi" {
		t.Fatalf("%q %v", buf[:n], err)
	}
	if got, err := r.get(t, ads); err == nil {
		t.Fatalf("video open, ads got through: %q", got)
	}
}
