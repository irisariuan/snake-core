//go:build windows

package tag

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows differs from the other systems in two ways.
//
// The DSCP value cannot be set with a socket option: Microsoft's list
// of IPPROTO_IP options says of IP_TOS "Do not use. Type of Service
// (TOS) settings should only be set using the Quality of Service API".
// That API is qWAVE (qos2.h): QOSAddSocketToFlow, which may be called
// before a TCP socket connects when the destination is passed, then
// QOSSetFlow with QOSSetOutgoingDSCPValue, which takes any DSCP value
// from a member of the Administrators group (the helper runs as the
// system).
//
// And the socket cannot be bound here to learn its port: Go binds a TCP
// socket itself right before it connects (ConnectEx needs a bound
// socket), and a second bind fails. The platform picks the port first
// So on Windows a marked connection is opened with Dial, which chooses
// the port before the dial and leaves the QoS flow when the connection
// closes.

// socket is the state of one outgoing socket.
type socket struct {
	// port is the local port the socket will be bound to; needed when
	// the mark registers the connection.
	port int

	handle windows.Handle
	flow   uint32
}

type socketKey struct{}

// Dial opens a connection to dst and carries out the context's mark on
// it. control, when set, runs on the socket first (the platform chooses
// the interface there). network is "tcp", "udp" or one of them with 4
// or 6.
func Dial(ctx context.Context, network string, dst netip.AddrPort, control func(fd uintptr) error) (net.Conn, error) {
	dl := net.Dialer{}
	var sock *socket
	if m, marked := From(ctx); marked {
		sock = &socket{}
		if m.Register != nil {
			// The router must know the port before the first packet.
			local, port, err := freePort(network, !dst.Addr().Unmap().Is4())
			if err != nil {
				return nil, err
			}
			dl.LocalAddr, sock.port = local, port
		}
		ctx = context.WithValue(ctx, socketKey{}, sock)
	}
	dl.ControlContext = func(ctx context.Context, nw, addr string, c syscall.RawConn) error {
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
	}
	c, err := dl.DialContext(ctx, network, dst.String())
	if err != nil {
		sock.release()
		return nil, err
	}
	if sock == nil {
		return c, nil
	}
	return &taggedConn{Conn: c, sock: sock}, nil
}

// taggedConn leaves its QoS flow when it closes.
type taggedConn struct {
	net.Conn
	sock *socket
	once sync.Once
}

func (t *taggedConn) Close() error {
	t.once.Do(t.sock.release)
	return t.Conn.Close()
}

// CloseWrite passes a half-close on (the engine's relay uses it).
func (t *taggedConn) CloseWrite() error {
	if cw, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return t.Conn.Close()
}

// freePort asks Windows for an unused local port.
func freePort(network string, v6 bool) (net.Addr, int, error) {
	host := "0.0.0.0:0"
	if v6 {
		host = "[::]:0"
	}
	if strings.HasPrefix(network, "udp") {
		c, err := net.ListenPacket("udp", host)
		if err != nil {
			return nil, 0, err
		}
		a := c.LocalAddr().(*net.UDPAddr)
		c.Close()
		return &net.UDPAddr{Port: a.Port}, a.Port, nil
	}
	l, err := net.Listen("tcp", host)
	if err != nil {
		return nil, 0, err
	}
	a := l.Addr().(*net.TCPAddr)
	l.Close()
	return &net.TCPAddr{Port: a.Port}, a.Port, nil
}

var (
	qwave                   = windows.NewLazySystemDLL("qwave.dll")
	qosCreateHandle         = qwave.NewProc("QOSCreateHandle")
	qosAddSocketToFlow      = qwave.NewProc("QOSAddSocketToFlow")
	qosSetFlow              = qwave.NewProc("QOSSetFlow")
	qosRemoveSocketFromFlow = qwave.NewProc("QOSRemoveSocketFromFlow")

	qosOnce sync.Once
	qosH    windows.Handle
	qosErr  error
)

const (
	qosTrafficTypeBestEffort = 0
	qosNonAdaptiveFlow       = 0x00000002
	qosSetOutgoingDSCPValue  = 2
)

func qosHandle() (windows.Handle, error) {
	qosOnce.Do(func() {
		if qosErr = qwave.Load(); qosErr != nil {
			return
		}
		version := struct{ major, minor uint16 }{1, 0}
		if r, _, e := qosCreateHandle.Call(uintptr(unsafe.Pointer(&version)), uintptr(unsafe.Pointer(&qosH))); r == 0 {
			qosErr = e
		}
	})
	return qosH, qosErr
}

// Apply carries out the context's mark on a socket of Dial that is not
// bound or connected yet. address is the destination.
func Apply(ctx context.Context, network, address string, fd uintptr) error {
	m, ok := From(ctx)
	if !ok {
		return nil
	}
	dst, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	s, _ := ctx.Value(socketKey{}).(*socket)
	if m.DSCP != 0 {
		if s == nil {
			return errors.New("set DSCP: no socket state in the dial's context")
		}
		if err := s.setDSCP(windows.Handle(fd), dst, m.DSCP); err != nil {
			return fmt.Errorf("set DSCP %d: %w", m.DSCP, err)
		}
	}
	if m.Register == nil {
		return nil
	}
	if s == nil || s.port == 0 {
		return errors.New("register: the local port was not chosen")
	}
	proto := "tcp"
	if strings.HasPrefix(network, "udp") {
		proto = "udp"
	}
	return m.Register(ctx, proto, s.port, dst)
}

func (s *socket) setDSCP(sock windows.Handle, dst netip.AddrPort, dscp int) error {
	h, err := qosHandle()
	if err != nil {
		return err
	}
	// The destination as a sockaddr; the port is in network byte order.
	port := uint16(dst.Port()>>8) | uint16(dst.Port()<<8)
	var sa unsafe.Pointer
	if a := dst.Addr().Unmap(); a.Is4() {
		sa = unsafe.Pointer(&windows.RawSockaddrInet4{Family: windows.AF_INET, Port: port, Addr: a.As4()})
	} else {
		sa = unsafe.Pointer(&windows.RawSockaddrInet6{Family: windows.AF_INET6, Port: port, Addr: a.As16()})
	}
	var flow uint32
	if r, _, e := qosAddSocketToFlow.Call(uintptr(h), uintptr(sock), uintptr(sa), qosTrafficTypeBestEffort, qosNonAdaptiveFlow, uintptr(unsafe.Pointer(&flow))); r == 0 {
		return fmt.Errorf("QOSAddSocketToFlow: %w", e)
	}
	runtime.KeepAlive(sa)
	s.handle, s.flow = sock, flow
	value := uint32(dscp)
	if r, _, e := qosSetFlow.Call(uintptr(h), uintptr(flow), qosSetOutgoingDSCPValue, unsafe.Sizeof(value), uintptr(unsafe.Pointer(&value)), 0, 0); r == 0 {
		s.release()
		return fmt.Errorf("QOSSetFlow: %w", e)
	}
	return nil
}

// release takes the socket out of its QoS flow, before it is closed.
func (s *socket) release() {
	if s == nil || s.flow == 0 {
		return
	}
	qosRemoveSocketFromFlow.Call(uintptr(qosH), uintptr(s.handle), uintptr(s.flow), 0)
	s.flow = 0
}
