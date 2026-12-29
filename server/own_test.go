package server

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// A device reaches the one port of this computer that is for devices, at each
// of its addresses, and it does not go through the engine; a stranger's address
// and the other ports stay refused.
func TestOwnPort(t *testing.T) {
	// Before a server reads them: this computer is at 192.0.2.7 too.
	local := func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(192, 0, 2, 7), Mask: net.CIDRMask(24, 32)}}, nil
	}
	own := func(port uint16) func(net.Conn) {
		if port != 7447 {
			return nil
		}
		return func(c net.Conn) {
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}
	w := newWorld(t, nil)
	w.srv.o.Own = own
	phone := w.join("phone", "mamba")
	wgw := newWGWorld(t)
	wgw.srv.o.Own = own
	tablet := wgw.join("tablet")
	interfaceAddrs = local
	w.srv.refreshLocal()
	wgw.srv.refreshLocal()
	gw, _ := gateway(w.conf)
	for name, c := range map[string]struct {
		dial func(context.Context, string, string) (net.Conn, error)
		gw   string
	}{"snakey": {phone.DialContext, gw.Addr().String()}, "wireguard": {tablet.DialContext, "10.97.0.1"}} {
		try := func(dst string) error {
			ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			conn, err := c.dial(ctx, "tcp", dst)
			if err != nil {
				return err
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			return say(conn)
		}
		for _, dst := range []string{c.gw + ":7447", "192.0.2.7:7447"} {
			if err := try(dst); err != nil {
				t.Errorf("%s: %s: %v", name, dst, err)
			}
		}
		for _, dst := range []string{c.gw + ":7446", "192.0.2.7:7446"} {
			if err := try(dst); err == nil {
				t.Errorf("%s reached %s", name, dst)
			}
		}
	}
	if r := append(w.eng.Records(), wgw.eng.Records()...); len(r) != 0 {
		t.Errorf("the engine saw %+v", r)
	}
	taken := false
	accept := func() (net.Conn, error) { taken = true; return nil, net.ErrClosed }
	for _, dst := range []string{"192.0.2.8:7447", "127.0.0.1:7447"} {
		if takeOwn(w.srv.o, gw, w.srv.isKnownLocal, netip.MustParseAddrPort(dst), accept) || taken {
			t.Errorf("%s counts as this computer's", dst)
		}
	}
	// While the list of addresses cannot be read, only the server's own counts.
	var unread locals
	interfaceAddrs = func() ([]net.Addr, error) { return nil, net.ErrClosed }
	if a := netip.MustParseAddr("93.184.216.34"); !unread.isLocal(a) || unread.isKnownLocal(a) {
		t.Error("an unreadable list makes another host this computer")
	}
	refused := false
	stranger := netip.AddrPortFrom(gw.Addr().Next().Next().Next().Next(), 9)
	(handler{w.srv}).TCP(stranger, netip.AddrPortFrom(gw.Addr(), 7447), accept, func() { refused = true })
	if !refused || taken {
		t.Error("an address that is no device's is let in")
	}
}
