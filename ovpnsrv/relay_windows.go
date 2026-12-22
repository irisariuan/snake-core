package ovpnsrv

import (
	"net"
	"net/netip"

	"golang.org/x/sys/windows"
)

// pktinfo is IP_PKTINFO and IPV6_PKTINFO (ws2ipdef.h).
const pktinfo = 19

// wantPktinfo asks for each packet's interface and address (send).
func wantPktinfo(c *net.UDPConn, v6 bool) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	level := windows.IPPROTO_IP
	if v6 {
		level = windows.IPPROTO_IPV6
	}
	var serr error
	if err := raw.Control(func(fd uintptr) { serr = windows.SetsockoptInt(windows.Handle(fd), level, pktinfo, 1) }); err != nil {
		return err
	}
	return serr
}

// send answers a packet that came with info. The control message
// received is the one to answer with: IN_PKTINFO and IN6_PKTINFO name
// the address and the interface (WSASendMsg).
func (c *udpSocket) send(b, info []byte, to netip.AddrPort) error {
	_, _, err := c.WriteMsgUDPAddrPort(b, info, to)
	return err
}

// pin: a TCP connection stays with the interface of its local address,
// as Windows' strong host model has it.
func pin(*net.TCPConn, bool) error { return nil }
