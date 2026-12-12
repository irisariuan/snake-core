//go:build darwin

package platform

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// On a Mac with a network: a socket bound by the host reaches the
// internet, and the gateway is found. (The iPhone uses the same calls;
// this is as close as a test without an iPhone gets.)
func TestAppleHostOnThisMac(t *testing.T) {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		t.Skip("no network:", err)
	}
	local := c.LocalAddr().(*net.UDPAddr).IP
	c.Close()
	var real *net.Interface
	ifs, _ := net.Interfaces()
	for i := range ifs {
		addrs, _ := ifs[i].Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap().String() == local.String() {
				real = &ifs[i]
			}
		}
	}
	if real == nil {
		t.Skip("the interface of the default route was not found")
	}
	h := &AppleHost{}
	if err := h.Protect(0); err == nil {
		t.Error("Protect worked without a network set")
	}
	if !h.SetNetwork(real.Name, real.Index, []netip.Addr{DNS4, netip.MustParseAddr("192.0.2.53")}) {
		t.Error("the first SetNetwork reported no change")
	}
	if h.SetNetwork(real.Name, real.Index, []netip.Addr{DNS4}) {
		t.Error("the same network reported a change")
	}
	if rs := h.Resolvers(); len(rs) != 1 || rs[0].String() != "192.0.2.53" {
		t.Errorf("Resolvers = %v, want the real one kept and the tunnel's own left out", rs)
	}
	t.Logf("interface %s (%d), gateway %v", real.Name, real.Index, h.Gateway())
	if !h.Gateway().IsValid() {
		t.Error("no gateway found")
	}

	sys := NewHosted(NewChanDevice("test", MTU, 8, func([]byte) {}), "test", h)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := sys.DialDirect(ctx, "tcp", netip.MustParseAddrPort("1.1.1.1:443"))
	if err != nil {
		t.Fatalf("bound dial: %v", err)
	}
	conn.Close()
}
