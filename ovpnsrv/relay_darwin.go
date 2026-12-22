package ovpnsrv

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// send answers a packet that came with info. For IPv6 the control
// message received is the one to answer with. For IPv4 it is not:
// ipi_spec_dst is empty in it, and with an interface in it macOS takes
// that interface's own address, also when the client asked another there
// (xnu udp_usrreq.c, udp_check_pktinfo). So the message names the
// address, and the socket is bound to the interface, which does not
// limit where it receives.
func (c *udpSocket) send(b, info []byte, to netip.AddrPort) error {
	if c.v6 {
		// (Not answered, unlike IPv4 below: a question that came in by
		// one interface for another's address.)
		_, _, err := c.WriteMsgUDPAddrPort(b, info, to)
		return err
	}
	idx, info := addressOnly(info)
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.sendBy(idx, b, info, to)
	if !errors.Is(err, unix.EADDRNOTAVAIL) || info == nil {
		return err
	}
	// It came in by one interface for another's address: answer by that
	// one (never by the routes: they lead into the capture).
	addr := [4]byte(info[unix.CmsgLen(0)+4:])
	if owner := c.owners[addr]; owner != 0 {
		if err := c.sendBy(owner, b, info, to); !errors.Is(err, unix.EADDRNOTAVAIL) && !errors.Is(err, unix.ENXIO) {
			return err
		}
		delete(c.owners, addr) // it moved, or its interface is gone
	}
	owner := indexOf(addr[:])
	if owner == 0 {
		return err
	}
	if c.owners == nil {
		c.owners = map[[4]byte]int{}
	}
	c.owners[addr] = owner // only this computer's addresses: a few
	return c.sendBy(owner, b, info, to)
}

// sendBy sends by interface idx (0: by the routes). c.mu is held.
func (c *udpSocket) sendBy(idx int, b, info []byte, to netip.AddrPort) error {
	if idx != c.bound {
		if err := bindTo(c.UDPConn, false, idx); err != nil {
			return err
		}
		c.bound = idx
	}
	_, _, err := c.WriteMsgUDPAddrPort(b, info, to)
	return err
}

// addressOnly turns a received IP_PKTINFO message into one that names
// only the address to answer from, and gives its interface (0 for
// loopback: this computer's own packets need none).
func addressOnly(info []byte) (int, []byte) {
	at := unix.CmsgLen(0) // struct in_pktinfo: ipi_ifindex, ipi_spec_dst, ipi_addr
	if len(info) < at+12 {
		return 0, nil
	}
	out := make([]byte, len(info))
	copy(out, info[:at])
	copy(out[at+4:at+8], info[at+8:at+12])
	idx := int(binary.NativeEndian.Uint32(info[at:]))
	if idx == loopback() {
		idx = 0
	}
	return idx, out
}

var loopback = sync.OnceValue(func() int {
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagLoopback != 0 {
			return ifc.Index
		}
	}
	return 0
})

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
	return bindTo(c, v6, idx)
}

// bindTo makes what the socket sends leave by interface idx (0: by the
// routes).
func bindTo(c syscall.Conn, v6 bool, idx int) error {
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
