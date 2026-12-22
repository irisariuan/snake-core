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

// guardedAddr is an address to guard and the iptables program for it.
type guardedAddr struct {
	bin  string
	self netip.Addr
}

// jump sends the packets for the address to the guard's chain.
func (g guardedAddr) jump() []string { return []string{"-d", g.self.String(), "-j", guardTable} }

// guards are the addresses to guard, IPv4's first. Without IPv6 in the
// kernel the interface has no address of it.
func (l *linux) guards() []guardedAddr {
	gs := []guardedAddr{{"iptables", Addr4.Addr()}}
	if ifc, err := net.InterfaceByName(l.name); err == nil {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr() == Addr6.Addr() {
				return append(gs, guardedAddr{"ip6tables", Addr6.Addr()})
			}
		}
	}
	return gs
}

// iptablesRaw runs an iptables command on the raw table.
func iptablesRaw(bin string, args ...string) error {
	_, err := run(bin, append([]string{"-w", "-t", "raw"}, args...)...)
	return err
}

// guardRules are the iptables form's chain: packets from this computer
// (on lo) and from the capture pass, others are dropped.
func guardRules(ifname string) [][]string {
	return [][]string{{"-i", "lo", "-j", "RETURN"}, {"-i", ifname, "-j", "RETURN"}, {"-j", "DROP"}}
}

// keep puts one address's guard in place with iptables if it is not, in
// one step.
func (g guardedAddr) keep(ifname string) error {
	jumps := iptablesRaw(g.bin, append([]string{"-C", "PREROUTING"}, g.jump()...)...) == nil
	good := jumps
	var b strings.Builder
	fmt.Fprintf(&b, "*raw\n:%s - [0:0]\n", guardTable)
	for _, r := range guardRules(ifname) {
		good = good && iptablesRaw(g.bin, append([]string{"-C", guardTable}, r...)...) == nil
		fmt.Fprintf(&b, "-A %s %s\n", guardTable, strings.Join(r, " "))
	}
	if good {
		return nil
	}
	if !jumps {
		fmt.Fprintf(&b, "-I PREROUTING %s\n", strings.Join(g.jump(), " "))
	}
	b.WriteString("COMMIT\n")
	return runIn(b.String(), g.bin+"-restore", "-w", "--noflush")
}

// runIn runs a program with in as its input.
func runIn(in, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(in)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// guard puts the guard in place where it is not. The interface has its
// addresses. err4 is what kept it from the IPv4 address, err6 from the
// IPv6 one.
func (l *linux) guard() (err4, err6 error) {
	if out, err := run("nft", "list", "table", "inet", guardTable); err == nil && l.nftGood(out) {
		return nil, nil
	}
	nerr := runIn(guardRuleset(l.name, Addr4.Addr(), Addr6.Addr()), "nft", "-f", "-")
	if nerr == nil {
		unguardIptables() // left by a helper that found no nft
		return nil, nil
	}
	for i, g := range l.guards() {
		err := g.keep(l.name)
		if err == nil {
			continue
		}
		err = fmt.Errorf("other devices cannot be kept from the helper's own address %s: %w", g.self, errors.Join(err, nerr))
		if i == 0 {
			err4 = err
		} else {
			err6 = err
		}
	}
	return err4, err6
}

// nftGood: the table nft lists has this interface's rules and is in use.
func (l *linux) nftGood(table string) bool {
	return strings.Count(table, " drop") == 2 && strings.Count(table, `"`+l.name+`"`) == 2 && !strings.Contains(table, "dormant")
}

// unguard takes the guard away, whichever form it has.
func unguard() {
	run("nft", "delete", "table", "inet", guardTable)
	unguardIptables()
}

func unguardIptables() {
	for _, g := range []guardedAddr{{"iptables", Addr4.Addr()}, {"ip6tables", Addr6.Addr()}} {
		if iptablesRaw(g.bin, "-S", guardTable) != nil {
			continue
		}
		for i := 0; i < 8 && iptablesRaw(g.bin, append([]string{"-D", "PREROUTING"}, g.jump()...)...) == nil; i++ {
		}
		iptablesRaw(g.bin, "-F", guardTable)
		iptablesRaw(g.bin, "-X", guardTable)
	}
}

// guardEvery is how often watchGuard looks.
const guardEvery = 5 * time.Second

// watchGuard keeps the guard in place until quit: a firewall that loads
// its rules again may flush everyone's (nftables' own service does). It
// logs what fails when that changes, not each time.
func (l *linux) watchGuard(quit, done chan struct{}) {
	defer close(done)
	t := time.NewTicker(guardEvery)
	defer t.Stop()
	said := ""
	for {
		l.fwMu.Lock()
		err4, err6 := l.guard()
		l.fwMu.Unlock()
		now := ""
		if err := errors.Join(err4, err6); err != nil {
			now = err.Error()
		}
		if now != said && now != "" {
			log.Printf("snaked: %s", now)
		} else if now != said {
			log.Print("snaked: other devices are kept from the helper's own addresses again")
		}
		said = now
		select {
		case <-quit:
			return
		case <-t.C:
		}
	}
}
