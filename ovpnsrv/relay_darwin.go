package ovpnsrv

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// pin keeps a TCP connection on the interface that has its local
// address. The kernel starts it there but looks for a route anew when
// the routes change, and finds the capture's (xnu tcp_input.c,
// tcp_rtlookup).
func pin(c *net.TCPConn, v6 bool) error {
	local, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok || local.IP.IsLoopback() {
		return nil
	}
	idx := indexOf(local.IP)
	if idx == 0 {
		return errors.New("no interface has the address")
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = raw.Control(func(fd uintptr) {
		if v6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
		}
	})
	if err != nil {
		return err
	}
	return serr
}

func indexOf(ip net.IP) int {
	ifs, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return ifc.Index
			}
		}
	}
	return 0
}
