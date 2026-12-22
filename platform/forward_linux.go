//go:build linux

package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
)

// Gateway mode on Linux (Forwarder).
//
// Packets that arrive on a devices' interface (lan; there may be several,
// each with rules of its own) are forwarded:
// that interface's own forwarding setting, not the global ip_forward,
// whose change resets every interface's settings (ip-sysctl.rst); the
// kernel looks at the incoming interface's setting only (route.c,
// IN_DEV_FORWARD(in_dev)). Rules then decide where they go:
//
//	9547  iif lan from NET lookup 29550   the devices' network, into the capture
//	9548  iif lan prohibit                anything else from lan, and everything
//	                                      when the capture's interface is gone
//	9549  iif snake0 to NET lookup main   the capture's answers, back to lan
//
// So the kernel fails closed on its own: if the helper dies, table 29550
// loses its only route with the interface, the lookup falls through and
// the prohibit rule drops the devices' packets instead of forwarding
// them past the policies. Packets to this computer's own addresses are
// not affected (the local table comes first, priority 0); the capture's
// own address, which is one of them, is guarded apart (guard_linux.go).
//
// What was changed is written to stateFile first, so the next start
// undoes what a helper that died left behind (cleanupForwarding).
const (
	fwPrioIn     = "9547"
	fwPrioBlock  = "9548"
	fwPrioReturn = "9549"
	fwComment    = "snake-gateway"
)

// stateFile records gateway mode's changes while they stand. /run is
// emptied at boot, as the changes are.
var stateFile = "/run/snake-gateway.json"

// forwarding is what Forward changed, to undo it.
type forwarding struct {
	Ins []ForwardIn `json:"ins"`
	// Old are the settings before (sysctl path -> value).
	Old map[string]string `json:"old"`
}

func sysctlPath(ifname, key string) string {
	return "/proc/sys/net/ipv4/conf/" + ifname + "/" + key
}

func readSysctl(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

// Forward makes each interface's devices on its networks (IPv4) reach
// the capture; none stops. Called again with the same arguments, it puts
// back what was changed behind its back (an interface made again starts
// with forwarding off).
func (l *linux) Forward(ins []ForwardIn) error {
	l.fwMu.Lock()
	defer l.fwMu.Unlock()
	if len(ins) == 0 {
		return l.unforwardLocked()
	}
	ins, err := normalForward(ins, l.name, validIfName)
	if err != nil {
		return err
	}
	for _, in := range ins {
		ifc, err := net.InterfaceByName(in.Lan)
		if err != nil {
			return fmt.Errorf("interface %s: %w", in.Lan, err)
		}
		// An iif rule on loopback matches this computer's own packets
		// (ip-rule(8)): the prohibit rule would cut it off.
		if ifc.Flags&net.FlagLoopback != 0 {
			return fmt.Errorf("%s is the loopback interface", in.Lan)
		}
	}
	// Devices whose packets come here anyway must not reach the capture's
	// own address (guard_linux.go). Looked at each time: a firewall that
	// loads its rules again may flush everyone's.
	if !l.guarded() {
		if err := l.guard(); err != nil {
			l.unforwardLocked()
			return err
		}
	}
	if fw := l.fw; fw != nil && sameForward(fw.Ins, ins) {
		return l.settingsLocked(fw)
	}
	if err := l.unforwardLocked(); err != nil {
		return err
	}
	fw := &forwarding{Ins: ins, Old: map[string]string{}}
	ifnames := []string{l.name}
	for _, in := range ins {
		ifnames = append(ifnames, in.Lan)
	}
	for _, ifname := range ifnames {
		path := sysctlPath(ifname, "forwarding")
		v, err := readSysctl(path)
		if err != nil {
			return err
		}
		fw.Old[path] = v
	}
	// Strict reverse path filtering (1, RHEL's default) drops the
	// devices' packets: the reverse lookup finds the capture's
	// interface, not lan (fib_frontend.c __fib_validate_source). The
	// kernel uses the larger of "all" and the interface's; loose (2)
	// on lan is enough.
	rpAll, _ := readSysctl(sysctlPath("all", "rp_filter"))
	for _, in := range ins {
		rpPath := sysctlPath(in.Lan, "rp_filter")
		rpLan, err := readSysctl(rpPath)
		if err != nil {
			return err
		}
		if rpAll == "1" || rpLan == "1" {
			fw.Old[rpPath] = rpLan
		}
	}
	// Recorded before anything changes: a crash from here on is undone
	// at the next start.
	if err := writeState(fw); err != nil {
		return err
	}
	l.fw = fw
	// The rules before forwarding is switched on, the prohibit rules
	// first: a crash in between leaves nothing forwarded past them.
	for _, in := range ins {
		if _, err := run("ip", "rule", "add", "iif", in.Lan, "prohibit", "priority", fwPrioBlock); err != nil {
			l.unforwardLocked()
			return err
		}
	}
	for _, in := range ins {
		for _, n := range in.Nets {
			if _, err := run("ip", "rule", "add", "iif", in.Lan, "from", n.String(), "lookup", table, "priority", fwPrioIn); err != nil {
				l.unforwardLocked()
				return err
			}
			if _, err := run("ip", "rule", "add", "iif", l.name, "to", n.String(), "lookup", "main", "priority", fwPrioReturn); err != nil {
				l.unforwardLocked()
				return err
			}
		}
	}
	if err := l.settingsLocked(fw); err != nil {
		l.unforwardLocked()
		return err
	}
	// A firewall may drop forwarded packets by default: let these
	// through, tagged so they are found again. Without iptables (or its
	// comment match) the firewall decides.
	if _, err := exec.LookPath("iptables"); err == nil {
		for _, in := range ins {
			for _, n := range in.Nets {
				run("iptables", "-w", "-I", "FORWARD", "-i", in.Lan, "-o", l.name, "-s", n.String(), "-m", "comment", "--comment", fwComment, "-j", "ACCEPT")
				run("iptables", "-w", "-I", "FORWARD", "-i", l.name, "-o", in.Lan, "-d", n.String(), "-m", "comment", "--comment", fwComment, "-j", "ACCEPT")
			}
		}
	}
	return nil
}

// settingsLocked writes the sysctls Forward wants. l.fwMu is held.
func (l *linux) settingsLocked(fw *forwarding) error {
	want := map[string]string{}
	for path := range fw.Old {
		if strings.HasSuffix(path, "/forwarding") {
			want[path] = "1"
		} else {
			want[path] = "2"
		}
	}
	for path, v := range want {
		if cur, err := readSysctl(path); err == nil && cur == v {
			continue
		}
		if err := os.WriteFile(path, []byte(v), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// unforwardLocked undoes Forward. l.fwMu is held.
func (l *linux) unforwardLocked() error {
	if l.fw == nil {
		return nil
	}
	l.fw = nil
	return cleanupForwarding()
}

// cleanupForwarding removes gateway mode's rules and puts back the
// settings stateFile recorded, whoever made them (this helper, or one
// that died).
func cleanupForwarding() error {
	var errs []error
	// Forwarding off first: until the rules are gone they still send
	// the devices into the capture or drop them.
	b, err := os.ReadFile(stateFile)
	if err == nil {
		var fw forwarding
		if json.Unmarshal(b, &fw) == nil {
			for path, v := range fw.Old {
				if !strings.HasPrefix(path, "/proc/sys/net/ipv4/conf/") || strings.Contains(path, "..") {
					continue
				}
				if err := os.WriteFile(path, []byte(v), 0o644); err != nil && !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, err)
				}
			}
		}
		if err := os.Remove(stateFile); err != nil {
			errs = append(errs, err)
		}
	}
	for _, p := range []string{fwPrioIn, fwPrioBlock, fwPrioReturn} {
		for i := 0; i < 4096; i++ {
			if _, err := run("ip", "rule", "del", "priority", p); err != nil {
				break
			}
		}
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		if out, err := run("iptables", "-w", "-S", "FORWARD"); err == nil {
			for _, line := range strings.Split(out, "\n") {
				f := strings.Fields(line)
				if len(f) < 2 || f[0] != "-A" || !strings.Contains(line, "--comment "+fwComment) {
					continue
				}
				f[0] = "-D"
				if _, err := run("iptables", append([]string{"-w"}, f...)...); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	return errors.Join(errs...)
}

func writeState(fw *forwarding) error {
	b, err := json.Marshal(fw)
	if err != nil {
		return err
	}
	tmp := stateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, stateFile)
}

// validIfName: Linux interface names may hold dots ("eth0.10"), never
// a slash, and are shorter than IFNAMSIZ (16, with the closing zero).
func validIfName(n string) bool {
	return n != "" && len(n) < 16 && !strings.ContainsAny(n, "/ \t\n") && n != "." && n != ".."
}

// RealRouter is the real network's router and its hardware address, to
// tell one network from another.
func (l *linux) RealRouter() (netip.Addr, string, error) {
	gw := l.Gateway()
	if !gw.IsValid() {
		return netip.Addr{}, "", ErrNoNetwork
	}
	out, err := run("ip", "neigh", "show", gw.String())
	if err != nil {
		return gw, "", nil
	}
	return gw, lladdrOf(out), nil
}
