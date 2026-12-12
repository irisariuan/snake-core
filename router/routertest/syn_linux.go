//go:build linux

package routertest

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

const seesDSCP = true

// listen keeps each connection's first packet (TCP_SAVE_SYN), as the
// router does.
func listen(addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1) })
	}}
	lc.SetMultipathTCP(false)
	return lc.Listen(context.Background(), "tcp", addr)
}

func synDSCP(c net.Conn) int {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return -1
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return -1
	}
	out := -1
	rc.Control(func(fd uintptr) {
		b, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVED_SYN)
		if err != nil || len(b) == 0 || b[0]>>4 != 4 {
			return
		}
		out = 0
		if len(b) > 1 {
			out = int(b[1]) >> 2
		}
	})
	return out
}
