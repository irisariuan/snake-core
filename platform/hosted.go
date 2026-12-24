package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/tag"
	"golang.zx2c4.com/wireguard/tun"
)

// Host is the app around the core on platforms where the app, not the
// core, owns the virtual interface and asks the operating system for
// everything (phones). On Android it is the app's VpnService.
type Host interface {
	// Protect keeps a socket that is not connected yet out of the
	// virtual interface.
	Protect(fd int) error
	// App names the app that owns a connection.
	App(network string, src, dst netip.AddrPort) config.App
	// Gateway is the IPv4 router of the real network.
	Gateway() netip.Addr
	// Resolvers are the resolvers of the real network.
	Resolvers() []netip.Addr
}

// NetworkHost is a Host that knows the networks the device is on.
type NetworkHost interface {
	// Networks are the networks reached without the default route.
	// known is false while the host cannot say; none is an answer too.
	Networks() (list []netip.Prefix, known bool)
}

// hosted is a System on an interface the host made.
type hosted struct {
	dev  tun.Device
	name string
	host Host
}

// NewHosted makes a System from a virtual interface the host has set
// up (addresses, routes, DNS4 and DNS6 as resolvers) and the host's
// answers.
func NewHosted(dev tun.Device, name string, h Host) System {
	return &hosted{dev: dev, name: name, host: h}
}

func (h *hosted) Device() tun.Device       { return h.dev }
func (h *hosted) Name() string             { return h.name }
func (h *hosted) Mark() uint32             { return 0 }
func (h *hosted) Gateway() netip.Addr      { return h.host.Gateway() }
func (h *hosted) Resolvers() []netip.Addr  { return h.host.Resolvers() }
func (h *hosted) Protect(netip.Addr) error { return nil } // sockets are protected one by one
func (h *hosted) Close() error             { return nil } // the routes go with the interface

func (h *hosted) ProtectSocket(fd int) error { return h.host.Protect(fd) }

// OnNetwork implements Neighbours. A host that does not know its networks
// has every private address count as near: they go out as they are, as
// before there was a question.
func (h *hosted) OnNetwork(a netip.Addr) bool {
	if n, ok := h.host.(NetworkHost); ok {
		if list, known := n.Networks(); known {
			return inNetworks(a, list) || Addr6.Contains(a)
		}
	}
	return config.LocalNetwork(a)
}

func (h *hosted) App(network string, src, dst netip.AddrPort) config.App {
	return h.host.App(network, src, dst)
}

func (h *hosted) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	// Nothing real lives at the interface's own addresses: a connection
	// there would only come back into the capture.
	if Addr4.Contains(dst.Addr().Unmap()) || Addr6.Contains(dst.Addr()) {
		return nil, errors.New("this address is the virtual interface itself")
	}
	d := net.Dialer{ControlContext: func(ctx context.Context, nw, addr string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if serr = h.host.Protect(int(fd)); serr == nil {
				serr = tag.Apply(ctx, nw, addr, fd)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	return d.DialContext(ctx, network, dst.String())
}
