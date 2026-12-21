//go:build linux

package platform

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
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
	fw   *forwarding // gateway mode, nil when off
}

// forwarding is what Forward changed, to undo it.
type forwarding struct {
	lan string
	// old are the interfaces' forwarding settings before (path -> value).
	old map[string]string
	// rules are the commands that added rules (ip rule, iptables), each
	// undone by the same with -D / del.
	rules [][]string
}

// fwPrio: the rule sending the capture's answers to forwarded packets
// back through the main table comes before the capture's own rule.
const fwPrio = "9549"

// Forward: packets that arrive on lan are forwarded (that interface's
// forwarding setting, not the global ip_forward, whose change resets
// every interface's settings), and, carrying no mark, the capture's rule
// sends them into the virtual interface. The capture's answers to them
// leave the virtual interface through the main table (a rule for
// packets coming in on it), so that interface forwards too. Where
// iptables exists, its FORWARD chain lets both ways through (a firewall
// may drop forwarded packets by default).
func (l *linux) Forward(lan string) error {
	l.fwMu.Lock()
	defer l.fwMu.Unlock()
	if l.fw != nil && l.fw.lan == lan {
		return nil
	}
	l.unforwardLocked()
	if lan == "" {
		return nil
	}
	if lan == l.name || !validIfName(lan) {
		return fmt.Errorf("%q cannot be the devices' interface", lan)
	}
	if _, err := net.InterfaceByName(lan); err != nil {
		return fmt.Errorf("interface %s: %w", lan, err)
	}
	fw := &forwarding{lan: lan, old: map[string]string{}}
	l.fw = fw
	for _, ifname := range []string{lan, l.name} {
		path := "/proc/sys/net/ipv4/conf/" + ifname + "/forwarding"
		old, err := os.ReadFile(path)
		if err != nil {
			l.unforwardLocked()
			return err
		}
		fw.old[path] = strings.TrimSpace(string(old))
		if err := os.WriteFile(path, []byte("1"), 0o644); err != nil {
			l.unforwardLocked()
			return err
		}
	}
	rule := []string{"ip", "rule", "add", "iif", l.name, "lookup", "main", "priority", fwPrio}
	if _, err := run(rule[0], rule[1:]...); err != nil {
		l.unforwardLocked()
		return err
	}
	fw.rules = append(fw.rules, rule)
	if _, err := exec.LookPath("iptables"); err == nil {
		for _, r := range [][]string{
			{"iptables", "-I", "FORWARD", "-i", lan, "-o", l.name, "-j", "ACCEPT"},
			{"iptables", "-I", "FORWARD", "-i", l.name, "-o", lan, "-j", "ACCEPT"},
		} {
			if _, err := run(r[0], r[1:]...); err == nil {
				fw.rules = append(fw.rules, r)
			}
		}
	}
	return nil
}

// validIfName: Linux interface names may hold dots ("eth0.10"), never
// a slash.
// (IFNAMSIZ 16 with the closing zero).
func validIfName(n string) bool {
	return n != "" && len(n) < 16 && !strings.ContainsAny(n, "/ \t\n") && n != "." && n != ".."
}

// unforwardLocked undoes Forward. l.fwMu is held.
func (l *linux) unforwardLocked() {
	fw := l.fw
	if fw == nil {
		return
	}
	l.fw = nil
	for i := len(fw.rules) - 1; i >= 0; i-- {
		r := append([]string(nil), fw.rules[i]...)
		switch r[0] {
		case "ip":
			r[2] = "del"
		case "iptables":
			r[1] = "-D"
		}
		run(r[0], r[1:]...)
	}
	for path, v := range fw.old {
		os.WriteFile(path, []byte(v), 0o644)
	}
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
	return nil
}
