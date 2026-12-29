package server

import (
	"net"
	"net/netip"

	"github.com/irisariuan/snake-core/platform"
)

// handler takes the connections the devices open (from the server's
// capture stack) and hands those a device may make to the engine.
type handler struct{ s *Server }

func (h handler) TCP(src, dst netip.AddrPort, accept func() (net.Conn, error), reject func()) {
	if gw, ok := h.s.Gateway(); ok {
		if _, ok := h.s.Device(src.Addr()); ok && takeOwn(h.s.o, gw, h.s.isKnownLocal, dst, accept) {
			return
		}
	}
	to, ok := h.s.dest(src, dst)
	if !ok {
		reject()
		return
	}
	h.s.o.Handler.TCP(src, to, accept, reject)
}

func (h handler) UDP(src, dst netip.AddrPort, conn net.Conn) {
	to, ok := h.s.dest(src, dst)
	if !ok {
		conn.Close()
		return
	}
	h.s.o.Handler.UDP(src, to, conn)
}

// takeOwn hands a device's connection to this computer itself to who takes that
// port (Options.Own): to the server's address in the devices' network gw, or to
// another one of this computer, by which it is known at home. false: it is not
// such a connection.
func takeOwn(o Options, gw netip.Prefix, isKnownLocal func(netip.Addr) bool, dst netip.AddrPort, accept func() (net.Conn, error)) bool {
	if o.Own == nil {
		return false
	}
	take := o.Own(dst.Port())
	a := dst.Addr().Unmap()
	if take == nil || a.IsLoopback() || a != gw.Addr() && !isKnownLocal(a) {
		return false
	}
	if c, err := accept(); err == nil {
		take(c)
	}
	return true
}

// dest says where a device's connection from src to dst may go (reach).
func (s *Server) dest(src, dst netip.AddrPort) (netip.AddrPort, bool) {
	gw, ok := s.Gateway()
	if !ok {
		return dst, false
	}
	if _, ok := s.Device(src.Addr()); !ok {
		// The router lets a session send only from its own address;
		// anything else is not a device's.
		return dst, false
	}
	return reach(gw, s.o.Resolver, s.isLocal, dst)
}

// reach says where a device's connection to dst may go: the same place,
// a real resolver for a lookup sent to the server's own address, or
// nowhere (ok false). The engine dials what it is handed as this
// computer, so a device must not reach what only this computer may:
// its loopback services, the helper's own virtual interface, other
// devices of the server (they are not each other's network), its own
// addresses (a connection to them would arrive as one from this
// computer itself, past its firewall; its public address would carry
// a device's tunnel inside itself), and addresses that mean "every
// host" or need an interface to make sense.
// gw is the server's address in the devices' network.
func reach(gw netip.Prefix, resolver func() (netip.AddrPort, bool), isLocal func(netip.Addr) bool, dst netip.AddrPort) (netip.AddrPort, bool) {
	a := dst.Addr().Unmap()
	switch {
	case a == gw.Addr():
		if dst.Port() != 53 || resolver == nil {
			return dst, false
		}
		r, ok := resolver()
		if !ok {
			return dst, false
		}
		return netip.AddrPortFrom(r.Addr(), 53), true
	case gw.Masked().Contains(a),
		!a.IsValid(), a.IsUnspecified(), a.IsLoopback(), a.IsMulticast(),
		a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(), a.IsInterfaceLocalMulticast(),
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}),
		platform.Addr4.Masked().Contains(a), platform.Addr6.Masked().Contains(a):
		return dst, false
	}
	if isLocal(a) {
		return dst, false
	}
	return netip.AddrPortFrom(a, dst.Port()), true
}
