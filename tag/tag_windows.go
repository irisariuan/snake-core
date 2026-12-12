//go:build windows

package tag

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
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
// and passes it in a Socket.

// Socket is the state of one outgoing socket. The platform creates it,
// attaches it to the dial's context and calls Release when the
// connection is closed.
type Socket struct {
	// Port is the local port the platform will bind the socket to;
	// needed when the mark registers the connection.
	Port int

	handle windows.Handle
	flow   uint32
}

type socketKey struct{}

// WithSocket attaches a socket's state to the context of its dial.
func WithSocket(ctx context.Context, s *Socket) context.Context {
	return context.WithValue(ctx, socketKey{}, s)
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

// Apply carries out the context's mark on a socket that is not bound or
// connected yet (call it from net.Dialer.ControlContext). address is
// the destination.
func Apply(ctx context.Context, network, address string, fd uintptr) error {
	m, ok := From(ctx)
	if !ok {
		return nil
	}
	dst, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	s, _ := ctx.Value(socketKey{}).(*Socket)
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
	if s == nil || s.Port == 0 {
		return errors.New("register: the local port was not chosen")
	}
	proto := "tcp"
	if strings.HasPrefix(network, "udp") {
		proto = "udp"
	}
	return m.Register(ctx, proto, s.Port, dst)
}

func (s *Socket) setDSCP(sock windows.Handle, dst netip.AddrPort, dscp int) error {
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
	s.handle, s.flow = sock, flow
	value := uint32(dscp)
	if r, _, e := qosSetFlow.Call(uintptr(h), uintptr(flow), qosSetOutgoingDSCPValue, unsafe.Sizeof(value), uintptr(unsafe.Pointer(&value)), 0, 0); r == 0 {
		s.Release()
		return fmt.Errorf("QOSSetFlow: %w", e)
	}
	return nil
}

// Release takes the socket out of its QoS flow. Call it before the
// socket is closed.
func (s *Socket) Release() {
	if s == nil || s.flow == 0 {
		return
	}
	qosRemoveSocketFromFlow.Call(uintptr(qosH), uintptr(s.handle), uintptr(s.flow), 0)
	s.flow = 0
}
