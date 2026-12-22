//go:build linux

package platform

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

// The guard of the capture's own addresses on Linux.
//
// This computer's connections have the virtual interface's addresses
// (Addr4, Addr6) as their source, so their answers only ever arrive on
// that interface. Linux takes a packet to any of its addresses from any
// interface, though (ip-sysctl.rst, arp_filter: "IP addresses are owned
// by the complete host on Linux, not by particular interfaces"):
// without the guard a device on the same network, or one that uses this
// computer as its gateway, could send packets into this computer's
// connections. wg-quick drops the same packets for WireGuard's
// interface (linux.bash, add_default).
//
// It stands while the capture does, gateway mode or not: in nftables as
// a table of its own, or, without nft, in iptables' raw table. Both drop
// before connection tracking and before another rule can accept.
const (
	guardTable   = "snake_guard"
	guardComment = "snake-guard"
)

// guardRuleset is the nftables form. The table is named before it is
// deleted, so the delete cannot fail; nft applies the whole text at once
// or not at all.
func guardRuleset(ifname string, self4, self6 netip.Addr) string {
	return fmt.Sprintf(`table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
	chain prerouting {
		type filter hook prerouting priority -300; policy accept;
		iifname != { "lo", "%[2]s" } ip daddr %[3]s drop
		iifname != { "lo", "%[2]s" } ip6 daddr %[4]s drop
	}
}
`, guardTable, ifname, self4, self6)
}

// guardRule is the iptables form, after the command (-C, -I, -D) and
// the chain. This computer's own packets to the address (on lo) pass; a
// packet from outside with one of its addresses as the source does not
// get this far (the kernel drops it as a martian).
func guardRule(ifname string, self netip.Addr) []string {
	return []string{"!", "-i", ifname, "-d", self.String(), "-m", "addrtype", "!", "--src-type", "LOCAL",
		"-m", "comment", "--comment", guardComment, "-j", "DROP"}
}

// guards are the iptables programs and the address each has to guard:
// without IPv6 in the kernel the interface has no address of it.
func (l *linux) guards() map[string]netip.Addr {
	m := map[string]netip.Addr{"iptables": Addr4.Addr()}
	if ifc, err := net.InterfaceByName(l.name); err == nil {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr() == Addr6.Addr() {
				m["ip6tables"] = Addr6.Addr()
			}
		}
	}
	return m
}

func iptablesRaw(bin, cmd string, rule []string) error {
	_, err := run(bin, append([]string{"-w", "-t", "raw", cmd, "PREROUTING"}, rule...)...)
	return err
}

// guarded: the guard is in place.
func (l *linux) guarded() bool {
	if _, err := run("nft", "list", "chain", "inet", guardTable, "prerouting"); err == nil {
		return true
	}
	for bin, self := range l.guards() {
		if iptablesRaw(bin, "-C", guardRule(l.name, self)) != nil {
			return false
		}
	}
	return true
}

// guard puts the guard in place. The interface has its addresses.
func (l *linux) guard() error {
	unguard()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(guardRuleset(l.name, Addr4.Addr(), Addr6.Addr()))
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	errs := []error{fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))}
	failed := false
	for bin, self := range l.guards() {
		if err := iptablesRaw(bin, "-I", guardRule(l.name, self)); err != nil {
			errs, failed = append(errs, err), true
		}
	}
	if !failed {
		return nil
	}
	return fmt.Errorf("other devices cannot be kept from the helper's own address: %w", errors.Join(errs...))
}

// unguard takes the guard away, whichever helper and form it is from.
func unguard() {
	run("nft", "delete", "table", "inet", guardTable)
	for _, bin := range []string{"iptables", "ip6tables"} {
		out, err := run(bin, "-w", "-t", "raw", "-S", "PREROUTING")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) > 2 && f[0] == "-A" && strings.Contains(line, "--comment "+guardComment) {
				iptablesRaw(bin, "-D", f[2:])
			}
		}
	}
}
