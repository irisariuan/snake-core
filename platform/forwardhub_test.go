package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

type hubFW struct {
	got  [][]ForwardIn
	fail string // an interface Forward refuses
}

func (f *hubFW) Forward(ins []ForwardIn) error {
	for _, in := range ins {
		if in.Lan == f.fail {
			return errors.New("refused " + in.Lan)
		}
	}
	f.got = append(f.got, ins)
	return nil
}
func (f *hubFW) RealInterface() (string, error)          { return "en0", nil }
func (f *hubFW) RealRouter() (netip.Addr, string, error) { return netip.Addr{}, "", nil }

func lans(ins []ForwardIn) string {
	var s []string
	for _, in := range ins {
		s = append(s, in.Lan)
	}
	return strings.Join(s, ",")
}

// Each user sets its own interfaces; the Forwarder gets them all, and a
// user's refused interface leaves the others running.
func TestForwardHub(t *testing.T) {
	fw := &hubFW{fail: "bad0"}
	h := NewForwardHub(fw)
	gw, vpn := h.Part("gateway"), h.Part("openvpn")
	n := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	if err := gw.Forward("en0", n); err != nil {
		t.Fatal(err)
	}
	if err := vpn.Forward("tun1", []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	if got := lans(fw.got[len(fw.got)-1]); got != "en0,tun1" {
		t.Fatalf("both: %q", got)
	}
	if err := vpn.Forward("bad0", n); err == nil {
		t.Fatal("a refused interface was taken")
	}
	if got := lans(fw.got[len(fw.got)-1]); got != "en0" {
		t.Fatalf("after a refusal: %q, want gateway's alone", got)
	}
	// The VPN's interface goes away: the gateway's next call fails, and
	// nothing is forwarded rather than a set no one asked for; once it
	// is back, both run again.
	if err := vpn.Forward("tun1", []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	fw.fail = "tun1"
	if err := gw.Forward("en0", n); err == nil {
		t.Fatal("no error with the VPN's interface gone")
	}
	if got := fw.got[len(fw.got)-1]; len(got) != 0 {
		t.Fatalf("after the failure: %v, want nothing forwarded", lans(got))
	}
	fw.fail = ""
	if err := gw.Forward("en0", n); err != nil {
		t.Fatal(err)
	}
	if got := lans(fw.got[len(fw.got)-1]); got != "en0,tun1" {
		t.Fatalf("back: %q", got)
	}
	vpn.Forward("", nil)
	if err := gw.Forward("", nil); err != nil {
		t.Fatal(err)
	}
	if got := fw.got[len(fw.got)-1]; len(got) != 0 {
		t.Fatalf("all off: %v", got)
	}
}

func TestNormalForward(t *testing.T) {
	ok := func(string) bool { return true }
	p := netip.MustParsePrefix
	got, err := normalForward([]ForwardIn{
		{Lan: "tun1", Nets: []netip.Prefix{p("10.99.0.7/24"), p("10.99.0.0/24"), p("fd00::/64")}},
		{Lan: "en0", Nets: []netip.Prefix{p("192.168.1.0/24")}},
	}, "snake0", ok)
	if err != nil || lans(got) != "en0,tun1" || len(got[1].Nets) != 1 || got[1].Nets[0] != p("10.99.0.0/24") {
		t.Fatalf("got %v, %v", got, err)
	}
	for name, ins := range map[string][]ForwardIn{
		"capture":  {{Lan: "snake0", Nets: []netip.Prefix{p("10.0.0.0/24")}}},
		"twice":    {{Lan: "en0", Nets: []netip.Prefix{p("10.0.0.0/24")}}, {Lan: "en0", Nets: []netip.Prefix{p("10.1.0.0/24")}}},
		"no IPv4":  {{Lan: "en0", Nets: []netip.Prefix{p("fd00::/64")}}},
		"overlap":  {{Lan: "en0", Nets: []netip.Prefix{p("10.0.0.0/16")}}, {Lan: "tun1", Nets: []netip.Prefix{p("10.0.5.0/24")}}},
		"bad name": {{Lan: "", Nets: []netip.Prefix{p("10.0.0.0/24")}}},
	} {
		valid := func(n string) bool { return n != "" }
		if _, err := normalForward(ins, "snake0", valid); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// askedFW learns its router's hardware address once it is sent something.
type askedFW struct {
	Forwarder
	asked string
}

func (f *askedFW) RealRouter() (netip.Addr, string, error) {
	mac := ""
	if f.asked != "" {
		mac = "aa:bb:cc:00:00:01"
	}
	return netip.MustParseAddr("127.0.0.1"), mac, nil
}

func (f *askedFW) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	f.asked += network + " " + dst.String()
	var d net.Dialer
	return d.DialContext(ctx, network, dst.String())
}

func TestRealRouterAsks(t *testing.T) {
	f := &askedFW{}
	p := NewForwardHub(f).Part("gateway")
	for range 2 {
		if _, mac, err := p.RealRouter(); err != nil || mac != "aa:bb:cc:00:00:01" || f.asked != "udp 127.0.0.1:9" {
			t.Fatalf("%q %v, asked %q", mac, err, f.asked)
		}
	}
}
