//go:build linux

package platform

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"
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
const guardTable = "snake_guard" // iptables' chain too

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

// guardRules are the iptables form, as a chain of its own: packets from
// this computer (on lo) and from the capture pass, others are dropped.
func guardRules(ifname string) [][]string {
	return [][]string{{"-i", "lo", "-j", "RETURN"}, {"-i", ifname, "-j", "RETURN"}, {"-j", "DROP"}}
}

// guardJump sends the packets for self there.
func guardJump(self netip.Addr) []string {
	return []string{"-d", self.String(), "-j", guardTable}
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

// iptablesRaw runs an iptables command on the raw table.
func iptablesRaw(bin string, args ...string) error {
	_, err := run(bin, append([]string{"-w", "-t", "raw"}, args...)...)
	return err
}

// guarded: the guard is in place, with its rules.
func (l *linux) guarded() bool {
	if out, err := run("nft", "list", "table", "inet", guardTable); err == nil {
		return strings.Count(out, " drop") == 2 && !strings.Contains(out, "dormant")
	}
	for bin, self := range l.guards() {
		if iptablesRaw(bin, append([]string{"-C", "PREROUTING"}, guardJump(self)...)...) != nil {
			return false
		}
		for _, r := range guardRules(l.name) {
			if iptablesRaw(bin, append([]string{"-C", guardTable}, r...)...) != nil {
				return false
			}
		}
	}
	return true
}

// guard puts the guard in place. The interface has its addresses.
func (l *linux) guard() error {
	// In one step, also in place of an older one.
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(guardRuleset(l.name, Addr4.Addr(), Addr6.Addr()))
	out, err := cmd.CombinedOutput()
	if err == nil {
		unguardIptables()
		return nil
	}
	errs := []error{fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))}
	unguardIptables()
	failed := false
	for bin, self := range l.guards() {
		if err := guardIptables(bin, l.name, self); err != nil {
			errs, failed = append(errs, err), true
		}
	}
	if !failed {
		return nil
	}
	return fmt.Errorf("other devices cannot be kept from the helper's own address: %w", errors.Join(errs...))
}

func guardIptables(bin, ifname string, self netip.Addr) error {
	if err := iptablesRaw(bin, "-N", guardTable); err != nil {
		return err
	}
	for _, r := range guardRules(ifname) {
		if err := iptablesRaw(bin, append([]string{"-A", guardTable}, r...)...); err != nil {
			return err
		}
	}
	return iptablesRaw(bin, append([]string{"-I", "PREROUTING"}, guardJump(self)...)...)
}

// unguard takes the guard away, whichever form it has.
func unguard() {
	run("nft", "delete", "table", "inet", guardTable)
	unguardIptables()
}

func unguardIptables() {
	for bin, self := range map[string]netip.Addr{"iptables": Addr4.Addr(), "ip6tables": Addr6.Addr()} {
		if iptablesRaw(bin, "-S", guardTable) != nil {
			continue
		}
		for i := 0; i < 8 && iptablesRaw(bin, append([]string{"-D", "PREROUTING"}, guardJump(self)...)...) == nil; i++ {
		}
		iptablesRaw(bin, "-F", guardTable)
		iptablesRaw(bin, "-X", guardTable)
	}
}

// guardEvery is how often watchGuard looks.
const guardEvery = 5 * time.Second

// watchGuard keeps the guard in place until quit: a firewall that loads
// its rules again may flush everyone's (nftables' own service does).
// It logs when that starts or stops working, not each time.
func (l *linux) watchGuard(quit, done chan struct{}) {
	defer close(done)
	t := time.NewTicker(guardEvery)
	defer t.Stop()
	said := ""
	for {
		l.fwMu.Lock()
		err := l.keepGuardLocked()
		l.fwMu.Unlock()
		now := ""
		if err != nil {
			now = err.Error()
		}
		switch {
		case now == said:
		case now == "":
			log.Print("snaked: other devices are kept from the helper's own address again")
		default:
			log.Printf("snaked: %s", now)
		}
		said = now
		select {
		case <-quit:
			return
		case <-t.C:
		}
	}
}

// keepGuardLocked puts the guard in place if it is not. l.fwMu is held.
func (l *linux) keepGuardLocked() error {
	if l.guarded() {
		return nil
	}
	return l.guard()
}
