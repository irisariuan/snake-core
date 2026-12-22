//go:build !windows

package ovpnsrv

import (
	"net"

	"golang.org/x/sys/unix"
)

// wantPktinfo asks for each packet's interface and address. The control
// message received is the one to answer with: struct in_pktinfo has the
// interface and, in ipi_spec_dst, the address to answer from.
func wantPktinfo(c *net.UDPConn, v6 bool) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = raw.Control(func(fd uintptr) {
		if v6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		}
	})
	if err != nil {
		return err
	}
	return serr
}
