//go:build linux

package platform

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/procinfo"
	"github.com/irisariuan/snake-core/tag"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// Linux: every packet without the core's mark is looked up in a routing
// table of its own whose only route is the virtual interface. The core's
// own sockets carry the mark and use the normal tables.
const (
	mark  = 0x736e // "sn"
	table = "29550"
	prio  = "9550"
)

type linux struct {
	dev  tun.Device
	name string

	fwMu sync.Mutex
	fw   *forwarding // gateway mode (forward_linux.go), nil when off

	// quit ends watchGuard, which closes done (nil: not started).
	quit, done chan struct{}
	quitOnce   sync.Once
}

// RealInterface: the main table's default route's interface.
func (l *linux) RealInterface() (string, error) {
	out, err := run("ip", "-4", "route", "show", "default")
	if err != nil {
		return "", err
	}
	if dev := devOf(out); dev != "" {
		return dev, nil
	}
	return "", ErrNoNetwork
}

// Open creates the virtual interface and routes the device's traffic
// into it. It needs root (CAP_NET_ADMIN).
func Open(name string) (System, error) {
	if name == "" {
		name = "snake0"
	}
	dev, err := tun.CreateTUN(name, MTU)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", name, err)
	}
	l := &linux{dev: dev, name: name}
	// What a helper that died left behind: the capture's rule (adding
	// it again would fail) and gateway mode's changes.
	for _, fam := range []string{"-4", "-6"} {
		for i := 0; i < 8; i++ {
			if _, err := run("ip", fam, "rule", "del", "not", "fwmark", strconv.Itoa(mark), "lookup", table, "priority", prio); err != nil {
				break
			}
		}
	}
	cleanupForwarding()
	steps := [][]string{
		{"addr", "add", Addr4.String(), "dev", name},
		{"-6", "addr", "add", Addr6.String(), "dev", name},
		{"link", "set", name, "up"},
		{"route", "add", "default", "dev", name, "table", table},
		{"rule", "add", "not", "fwmark", strconv.Itoa(mark), "lookup", table, "priority", prio},
	}
	v6 := [][]string{
		{"-6", "route", "add", "default", "dev", name, "table", table},
		{"-6", "rule", "add", "not", "fwmark", strconv.Itoa(mark), "lookup", table, "priority", prio},
	}
	for i, s := range steps {
		if _, err := run("ip", s...); err != nil {
			// IPv6 can be off in the kernel: the address step may fail.
			if i == 1 {
				v6 = nil
				continue
			}
			l.Close()
			dev.Close()
			return nil, err
		}
	}
	for _, s := range v6 {
		if _, err := run("ip", s...); err != nil {
			break
		}
	}
	// The capture works without the guard (a kernel without netfilter);
	// gateway mode does not start then (Forward).
	if err := l.guard(); err != nil {
		log.Printf("snaked: %v", err)
	}
	l.quit, l.done = make(chan struct{}), make(chan struct{})
	go l.watchGuard(l.quit, l.done)
	return l, nil
}

func (l *linux) Device() tun.Device { return l.dev }
func (l *linux) Name() string       { return l.name }
func (l *linux) Mark() uint32       { return mark }

func (l *linux) Gateway() netip.Addr {
	out, err := run("ip", "-4", "route", "show", "default")
	if err != nil {
		return netip.Addr{}
	}
	return gatewayOf(out)
}

func (l *linux) Protect(netip.Addr) error { return nil } // the mark does it

func (l *linux) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{ControlContext: func(ctx context.Context, nw, addr string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark); serr == nil {
				serr = tag.Apply(ctx, nw, addr, fd)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	return d.DialContext(ctx, network, dst.String())
}

// ListenControl marks a server socket like the helper's own: the mark's
// rule sends its packets (TCP connections accepted on it inherit the
// mark) through the main routing table, past the virtual interface.
func (l *linux) ListenControl(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
	}); err != nil {
		return err
	}
	return serr
}

// ListenFollowsNetwork: the mark does not name an interface.
func (l *linux) ListenFollowsNetwork() bool { return false }

func (l *linux) App(network string, src, dst netip.AddrPort) config.App {
	a, _ := procinfo.Find(network, src, dst)
	return a
}

func (l *linux) Close() error {
	l.fwMu.Lock()
	l.unforwardLocked()
	l.fwMu.Unlock()
	// The routes go with the interface; the rules do not.
	run("ip", "rule", "del", "not", "fwmark", strconv.Itoa(mark), "lookup", table, "priority", prio)
	run("ip", "-6", "rule", "del", "not", "fwmark", strconv.Itoa(mark), "lookup", table, "priority", prio)
	if l.quit != nil {
		l.quitOnce.Do(func() { close(l.quit) })
		<-l.done
	}
	// The addresses go before their guard (closing the device twice does
	// nothing).
	l.dev.Close()
	unguard()
	return nil
}
