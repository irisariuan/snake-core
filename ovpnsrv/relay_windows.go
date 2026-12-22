package ovpnsrv

import (
	"net"

	"golang.org/x/sys/windows"
)

// pktinfo is IP_PKTINFO and IPV6_PKTINFO (ws2ipdef.h).
const pktinfo = 19

// wantPktinfo asks for each packet's interface and address. The control
// message received is the one to answer with (WSASendMsg: IN_PKTINFO
// names the source address and the interface to send from).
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

// pin: a TCP connection stays with the interface of its local address,
// as Windows' strong host model has it.
func pin(*net.TCPConn, bool) error { return nil }
