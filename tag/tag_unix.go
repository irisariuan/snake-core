//go:build linux || darwin

package tag

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/sys/unix"
)

// Apply carries out the context's mark on a socket that is not bound or
// connected yet (call it from net.Dialer.ControlContext, after any
// option that chooses the interface). address is the destination.
func Apply(ctx context.Context, network, address string, fd uintptr) error {
	m, ok := From(ctx)
	if !ok {
		return nil
	}
	v6 := strings.HasSuffix(network, "6")
	if m.DSCP != 0 {
		var err error
		if v6 {
			err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, m.DSCP<<2)
		} else {
			err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, m.DSCP<<2)
		}
		if err != nil {
			return fmt.Errorf("set DSCP %d: %w", m.DSCP, err)
		}
	}
	if m.Register == nil {
		return nil
	}
	dst, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	// Bind now, to any address and a port the system picks, so the
	// port is known before the first packet leaves.
	var sa unix.Sockaddr = &unix.SockaddrInet4{}
	if v6 {
		sa = &unix.SockaddrInet6{}
	}
	if err := unix.Bind(int(fd), sa); err != nil {
		return fmt.Errorf("bind: %w", err)
	}
	local, err := unix.Getsockname(int(fd))
	if err != nil {
		return err
	}
	port := 0
	switch a := local.(type) {
	case *unix.SockaddrInet4:
		port = a.Port
	case *unix.SockaddrInet6:
		port = a.Port
	}
	proto := "tcp"
	if strings.HasPrefix(network, "udp") {
		proto = "udp"
	}
	return m.Register(ctx, proto, port, dst)
}
