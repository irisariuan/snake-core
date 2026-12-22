package ovpnsrv

import (
	"net"
	"net/netip"
)

// Linux has no relay outside the tests.

// send answers a packet that came with info: struct in_pktinfo has the
// address to answer from in ipi_spec_dst already.
func (c *udpSocket) send(b, info []byte, to netip.AddrPort) error {
	_, _, err := c.WriteMsgUDPAddrPort(b, info, to)
	return err
}

func pin(*net.TCPConn, bool) error { return nil }
