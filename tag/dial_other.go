//go:build !windows

package tag

import (
	"context"
	"net"
	"net/netip"
	"syscall"
)

// Dial opens a connection to dst and carries out the context's mark on
// it. control, when set, runs on the socket first (a platform chooses
// the interface or sets its own mark there).
func Dial(ctx context.Context, network string, dst netip.AddrPort, control func(fd uintptr) error) (net.Conn, error) {
	d := net.Dialer{ControlContext: func(ctx context.Context, nw, addr string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if control != nil {
				serr = control(fd)
			}
			if serr == nil {
				serr = Apply(ctx, nw, addr, fd)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	return d.DialContext(ctx, network, dst.String())
}
