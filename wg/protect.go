package wg

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
)

// ProtectedBind carries a tunnel's encrypted packets on sockets that
// protect was called for before anything is sent on them: on phones
// that is what keeps the tunnel's own packets out of the virtual
// interface (Android: VpnService.protect).
//
// Where wireguard-go's own sockets can be reached (Android), they are
// used, with their batched sending; elsewhere a plain socket pair is.
func ProtectedBind(protect func(fd int) error) conn.Bind {
	std := conn.NewStdNetBind()
	if _, ok := std.(conn.PeekLookAtSocketFd); ok {
		return &peekBind{Bind: std, protect: protect}
	}
	return &plainBind{protect: protect}
}

// ControlBind carries a tunnel's encrypted packets on sockets control was
// called for before they are bound, as net.ListenConfig calls it: for a
// server, whose clients may be anywhere (platform.ListenControl).
func ControlBind(control func(network, address string, c syscall.RawConn) error) conn.Bind {
	return &plainBind{control: control}
}

// peekBind protects wireguard-go's sockets right after they are opened.
// The device holds its lock while Open runs, so nothing is sent before
// Open returns.
type peekBind struct {
	conn.Bind
	protect func(fd int) error
}

func (b *peekBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	peek := b.Bind.(conn.PeekLookAtSocketFd)
	// A family the device does not have has no socket: its error is
	// not one.
	if fd, err := peek.PeekLookAtSocketFd4(); err == nil {
		if err := b.protect(fd); err != nil {
			b.Bind.Close()
			return nil, 0, err
		}
	}
	if fd, err := peek.PeekLookAtSocketFd6(); err == nil {
		if err := b.protect(fd); err != nil {
			b.Bind.Close()
			return nil, 0, err
		}
	}
	return fns, actual, nil
}

// plainBind is one UDP socket per address family, protected when it is
// created.
type plainBind struct {
	protect func(fd int) error
	control func(network, address string, c syscall.RawConn) error // instead of protect

	mu     sync.Mutex
	v4, v6 *net.UDPConn
}

func (b *plainBind) listen(network string, port int) (*net.UDPConn, int, error) {
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		if b.control != nil {
			return b.control(network, address, c)
		}
		var perr error
		if err := c.Control(func(fd uintptr) { perr = b.protect(int(fd)) }); err != nil {
			return err
		}
		return perr
	}}
	pc, err := lc.ListenPacket(nil, network, net.JoinHostPort("", itoa(port)))
	if err != nil {
		return nil, 0, err
	}
	u := pc.(*net.UDPConn)
	if b.control != nil {
		// As wireguard-go asks for on its own sockets: a server gets
		// bursts from many clients. The system may give less.
		u.SetReadBuffer(socketBuffer)
		u.SetWriteBuffer(socketBuffer)
	}
	return u, u.LocalAddr().(*net.UDPAddr).Port, nil
}

// socketBuffer is wireguard-go's (conn/controlfns.go).
const socketBuffer = 7 << 20

// addrInUse: another socket has the port. On Windows Go's EADDRINUSE is
// not the system's: it says WSAEADDRINUSE, or WSAEACCES when the other
// socket is exclusive.
func addrInUse(err error) bool {
	if runtime.GOOS == "windows" {
		return errors.Is(err, syscall.Errno(10048)) || errors.Is(err, syscall.Errno(10013))
	}
	return errors.Is(err, syscall.EADDRINUSE)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for ; n > 0; n /= 10 {
		i--
		b[i] = byte('0' + n%10)
	}
	return string(b[i:])
}

func (b *plainBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.v4 != nil || b.v6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	var v4, v6 *net.UDPConn
	var err4, err6 error
	p := int(port)
	// Both families on the same port; with a port the system picks, the
	// IPv6 socket may find it taken: try again with another.
	for try := 0; try < 100; try++ {
		p = int(port)
		v4, p, err4 = b.listen("udp4", p)
		if err4 != nil {
			p = int(port)
		}
		var p6 int
		v6, p6, err6 = b.listen("udp6", p)
		if err6 != nil && port == 0 && v4 != nil && addrInUse(err6) {
			v4.Close()
			v4 = nil
			continue
		}
		// Without IPv6, the port is IPv4's: the caller opens it again
		// after a network change.
		if err6 == nil {
			p = p6
		}
		break
	}
	if v4 == nil && v6 == nil {
		return nil, 0, errors.Join(err4, err6)
	}
	// A server's clients dial one port, mostly over IPv4: with that taken
	// by another program, half a server would look like a working one. (A
	// machine without IPv6 has only IPv4.)
	if b.control != nil && (v4 == nil || addrInUse(err6)) {
		if v4 != nil {
			v4.Close()
		}
		if v6 != nil {
			v6.Close()
		}
		return nil, 0, errors.Join(err4, err6)
	}
	var fns []conn.ReceiveFunc
	for _, c := range []*net.UDPConn{v4, v6} {
		if c == nil {
			continue
		}
		fns = append(fns, func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, from, err := c.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			sizes[0] = n
			eps[0] = &conn.StdNetEndpoint{AddrPort: netip.AddrPortFrom(from.Addr().Unmap(), from.Port())}
			return 1, nil
		})
	}
	b.v4, b.v6 = v4, v6
	return fns, uint16(p), nil
}

func (b *plainBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var err error
	if b.v4 != nil {
		err = errors.Join(err, b.v4.Close())
		b.v4 = nil
	}
	if b.v6 != nil {
		err = errors.Join(err, b.v6.Close())
		b.v6 = nil
	}
	return err
}

func (b *plainBind) SetMark(uint32) error { return nil }
func (b *plainBind) BatchSize() int       { return 1 }

func (b *plainBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: ap}, nil
}

func (b *plainBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	c := b.v4
	if e.Addr().Is6() {
		c = b.v6
	}
	b.mu.Unlock()
	if c == nil {
		return syscall.EAFNOSUPPORT
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, e.AddrPort); err != nil {
			return err
		}
	}
	return nil
}
