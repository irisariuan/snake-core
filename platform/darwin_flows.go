//go:build darwin && !ios

package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/tag"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// flowHost is macOS with Apple's network extension: the system hands the
// connections to the app's transparent proxy, which hands them to the
// helper (package flows). So there is no interface, no route and no
// resolver entry of the helper's here, and its own sockets need nothing
// to stay out: the extension leaves the helper's connections alone.
//
// It cannot take other computers' packets (Forwarder): gateway mode and
// the OpenVPN server need the virtual interface.
type flowHost struct {
	dev tun.Device
	app func(src netip.AddrPort) config.App

	mu       sync.Mutex
	realIf   string
	gw4, gw6 string
	addrs    string
	offline  bool
	real     []netip.Addr
	rtsock   int
	changes  chan struct{}
}

// FlowsName is what the helper calls its interface while connections come
// from Apple's network extension.
const FlowsName = "Apple network extension"

// OpenFlows is the System for connections from the extension; app is the
// program of one (flows.Server.App).
func OpenFlows(app func(src netip.AddrPort) config.App) (System, error) {
	cleanupForwarding()
	h := &flowHost{
		// The daemon's capture needs a device: this one stays silent.
		dev: NewChanDevice(FlowsName, MTU, 1, func([]byte) {}),
		app: app, changes: make(chan struct{}, 1),
	}
	if _, err := h.Refresh(); err != nil && !errors.Is(err, ErrNoNetwork) {
		return nil, err
	}
	h.rtsock = watchRoutes(func() {
		select {
		case h.changes <- struct{}{}:
		default:
		}
	})
	return h, nil
}

func (h *flowHost) Refresh() (bool, error) {
	iface, _, gw4, gw6, addrs, err := findReal()
	var real []netip.Addr
	if err == nil {
		real = resolvers()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		if errors.Is(err, ErrNoNetwork) {
			h.offline = true
		}
		return false, err
	}
	changed := iface != h.realIf || gw4 != h.gw4 || gw6 != h.gw6 || addrs != h.addrs
	h.offline, h.realIf, h.gw4, h.gw6, h.addrs, h.real = false, iface, gw4, gw6, addrs, real
	return changed, nil
}

func (h *flowHost) Offline() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.offline
}

func (h *flowHost) Changes() <-chan struct{} { return h.changes }

func (h *flowHost) OnLink(a netip.Addr) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return onLink(h.addrs, a)
}

func (h *flowHost) Resolvers() []netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]netip.Addr(nil), h.real...)
}

func (h *flowHost) Gateway() netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	a, _ := netip.ParseAddr(h.gw4)
	return a
}

func (h *flowHost) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{ControlContext: func(ctx context.Context, nw, addr string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = tag.Apply(ctx, nw, addr, fd) }); err != nil {
			return err
		}
		return serr
	}}
	return d.DialContext(ctx, network, dst.String())
}

func (h *flowHost) App(_ string, src, _ netip.AddrPort) config.App { return h.app(src) }

func (h *flowHost) Device() tun.Device       { return h.dev }
func (h *flowHost) Name() string             { return FlowsName }
func (h *flowHost) Mark() uint32             { return 0 }
func (h *flowHost) Protect(netip.Addr) error { return nil }

func (h *flowHost) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rtsock >= 0 {
		unix.Close(h.rtsock)
		h.rtsock = -1
	}
	return nil
}
