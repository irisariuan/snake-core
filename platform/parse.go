package platform

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ResolvConf returns the nameserver addresses of the resolv.conf at
// path (none when it cannot be read).
func ResolvConf(path string) []netip.Addr {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return parseResolvConf(string(b))
}

// parseResolvConf returns the nameserver addresses of a resolv.conf.
func parseResolvConf(text string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		// An IPv6 link-local server carries its interface: fe80::1%en0.
		host, _, _ := strings.Cut(f[1], "%")
		if a, err := netip.ParseAddr(host); err == nil && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
			out = append(out, a)
		}
	}
	return out
}

// OnlyStub reports whether the resolv.conf files name a resolver on this
// computer (127.0.0.53) and no other. Files that are not there count as
// empty.
func OnlyStub(paths ...string) bool {
	stub := false
	for _, path := range paths {
		b, _ := os.ReadFile(path)
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || f[0] != "nameserver" {
				continue
			}
			a, err := netip.ParseAddr(f[1])
			if err != nil || !a.Unmap().IsLoopback() {
				return false
			}
			stub = true
		}
	}
	return stub
}

// defaultRoute reads `netstat -nr` output for the first default route
// with a gateway address: its gateway and interface. Columns:
// Destination Gateway Flags Netif [Expire].
func defaultRoute(out string) (gateway, iface string) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "default" || strings.HasPrefix(f[1], "link#") {
			continue
		}
		// A virtual interface's default route is not the real network.
		if strings.HasPrefix(f[3], "utun") {
			continue
		}
		// A route bound to one interface's scope (flag I, RTF_IFSCOPE in
		// xnu's netstat) is not the system's default: Open adds such a
		// route itself, and after a network change the old one would
		// otherwise be taken for the real network.
		if strings.Contains(f[2], "I") {
			continue
		}
		return f[1], f[3]
	}
	return "", ""
}

// gatewayOf reads the gateway from `ip route show default` ("default via
// 192.168.1.1 dev eth0 ..."): the first one listed.
func gatewayOf(out string) netip.Addr {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for i := 0; i+1 < len(f); i++ {
			if f[0] == "default" && f[i] == "via" {
				if a, err := netip.ParseAddr(f[i+1]); err == nil {
					return a
				}
			}
		}
	}
	return netip.Addr{}
}

// devOf is the interface of the first default route in the output of
// `ip route show default`.
func devOf(out string) string {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for i := 0; i+1 < len(f); i++ {
			if f[0] == "default" && f[i] == "dev" {
				return f[i+1]
			}
		}
	}
	return ""
}

// lladdrOf is the hardware address in the output of `ip neigh show A`.
func lladdrOf(out string) string {
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "lladdr" {
			return strings.ToLower(f[i+1])
		}
	}
	return ""
}

// arpMAC is the hardware address in macOS arp(8) output ("? (A) at
// HW on IF ..."), with each byte in two digits (arp leaves out
// leading zeros).
func arpMAC(out string) string {
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "at" {
			parts := strings.Split(f[i+1], ":")
			if len(parts) != 6 {
				return ""
			}
			for j, p := range parts {
				if len(p) == 1 {
					parts[j] = "0" + p
				}
			}
			return strings.ToLower(strings.Join(parts, ":"))
		}
	}
	return ""
}

// arpWindowsMAC is gw's hardware address in Windows "arp -a" output
// (a line "  ADDRESS  PHYSICAL-ADDRESS  TYPE" per entry, the physical
// address in hyphenated hex, Microsoft's arp reference), in the
// colon form the other systems give. An empty or broadcast entry is
// no address.
func arpWindowsMAC(out string, gw netip.Addr) string {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != gw.String() {
			continue
		}
		parts := strings.Split(f[1], "-")
		if len(parts) != 6 {
			continue
		}
		ok := true
		for _, p := range parts {
			if _, err := strconv.ParseUint(p, 16, 8); err != nil || len(p) != 2 {
				ok = false
			}
		}
		m := strings.ToLower(strings.Join(parts, ":"))
		if ok && m != "00:00:00:00:00:00" && m != "ff:ff:ff:ff:ff:ff" {
			return m
		}
	}
	return ""
}

// fwIn is one interface's devices (macOS, forward_darwin.go), with this
// computer's own addresses there (ownAddrs): its own packets leave
// through that interface, the devices' must not.
type fwIn struct {
	Lan  string         `json:"lan"`
	Nets []netip.Prefix `json:"nets"`
	Own  []netip.Addr   `json:"own"`
}

// ownOf picks from all (each interface's addresses) what ownAddrs says.
func ownOf(all map[string][]netip.Prefix, lan string, nets []netip.Prefix) (own []netip.Addr, at netip.Addr) {
	for name, ps := range all {
		for _, p := range ps {
			a := p.Addr().Unmap()
			on := slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(a) })
			if a.Is4() && (name == lan || on) {
				own = append(own, a)
			}
			if on && name == lan && (!at.IsValid() || a.Less(at)) {
				at = a
			}
		}
	}
	slices.SortFunc(own, netip.Addr.Compare)
	return slices.Compact(own), at
}

// fwOthers are the interfaces besides the devices' that have neighbours,
// with their networks, and all of this computer's addresses.
type fwOthers struct {
	Ins  []fwOther    `json:"ins,omitempty"`
	Self []netip.Addr `json:"self,omitempty"`
}

type fwOther struct {
	If   string         `json:"if"`
	Nets []netip.Prefix `json:"nets"`
}

func (o fwOthers) equal(p fwOthers) bool {
	return slices.Equal(o.Self, p.Self) && slices.EqualFunc(o.Ins, p.Ins, func(a, b fwOther) bool {
		return a.If == b.If && slices.Equal(a.Nets, b.Nets)
	})
}

// pfRules is gateway mode's pf anchor on macOS (forward_darwin.go).
// The devices are their networks without this computer's own addresses
// there.
//   - Their packets may leave only through the capture (utun): not
//     through lan nor any other interface (another VPN's, a bridge's,
//     another interface's devices), where they would pass the policies
//     by. Each interface (ins) has its own devices and networks.
//   - Packets from them may arrive only on their own interface: pf
//     does not tie a source address to an interface, and a device on
//     one could pose as another interface's.
//   - A device may send only as one of its interface's devices, unless
//     the packet is for this computer itself (its addresses there,
//     255.255.255.255, a multicast): with another source, even this
//     computer's, it would be forwarded unseen by the rules above, past
//     the policies where a route leads around the capture (tunnel
//     endpoints). Linux and Windows drop such packets too.
//   - Packets to them may arrive only from lan or the capture: macOS
//     forwards between all interfaces, and other networks may not reach
//     the devices through this computer.
//   - Computers on its other networks (others) may send to this one
//     only, as before macOS forwarded: it would pass them on to
//     wherever a route leads around the capture, such as another VPN.
//     Only by their networks' addresses: a rule for any source would
//     cut this computer off on a network it has just joined, until the
//     rules are loaded again (or for good, with the helper gone). So a
//     made-up source still passes, one way: no answer comes back to it.
//     A DHCP server's answer goes to an address not ours yet. A new
//     address on a network of the same numbers is out of its
//     neighbours' reach until the rules are loaded again. Virtual
//     machines are out of their reach too, also through a port macOS
//     redirects: a host-only one must stay so.
//   - Packets to the capture's own address may arrive only through the
//     capture (or from this computer, lo0): with forwarding on, macOS
//     no longer drops them on other interfaces (ip_input.c, the check
//     for utun addresses applies only while ipforwarding is 0), and a
//     device could inject into this computer's own connections.
func pfRules(ins []fwIn, others fwOthers, capture string, self netip.Addr) string {
	var b strings.Builder
	if len(others.Ins) > 0 {
		here := []string{"224.0.0.0/4", "255.255.255.255"}
		for i, o := range others.Ins {
			var ns []string
			for _, n := range o.Nets {
				ns = append(ns, n.String())
				here = append(here, broadcastOf(n).String())
			}
			fmt.Fprintf(&b, "table <snake-gw-other%d> const { %s }\n", i, strings.Join(ns, ", "))
		}
		for _, a := range others.Self {
			here = append(here, a.String())
		}
		fmt.Fprintf(&b, "table <snake-gw-self> const { %s }\n", strings.Join(here, ", "))
	}
	for i, in := range ins {
		var d, ns, here []string
		for _, n := range in.Nets {
			d = append(d, n.String())
			ns = append(ns, n.String())
		}
		for _, a := range in.Own {
			d = append(d, "!"+a.String())
			here = append(here, a.String())
		}
		here = append(here, "224.0.0.0/4", "255.255.255.255")
		for _, t := range []struct {
			name  string
			addrs []string
		}{{"devs", d}, {"nets", ns}, {"here", here}} {
			fmt.Fprintf(&b, "table <snake-gw-%s%d> const { %s }\n", t.name, i, strings.Join(t.addrs, ", "))
		}
	}
	for i, o := range others.Ins {
		fmt.Fprintf(&b, "pass in quick on %s inet proto udp from <snake-gw-other%d> port 67 to <snake-gw-other%d> port 68 no state\n", o.If, i, i)
		fmt.Fprintf(&b, "block drop in quick on %s inet from <snake-gw-other%d> to ! <snake-gw-self>\n", o.If, i)
	}
	// Before any pass: the order of ins must not matter. The capture
	// never sends with a device's source (it answers a device as the
	// host it reached, and reaches other devices as this computer), so
	// these drop nothing it sends.
	for i, in := range ins {
		fmt.Fprintf(&b, "block drop in quick on ! %s inet from <snake-gw-devs%d>\n", in.Lan, i)
		fmt.Fprintf(&b, "block drop in quick on %s inet from ! <snake-gw-devs%d> to ! <snake-gw-here%d>\n", in.Lan, i, i)
	}
	for i, in := range ins {
		fmt.Fprintf(&b, `block drop out quick on ! %s inet from <snake-gw-devs%d> to ! <snake-gw-nets%d>
pass in quick on %s inet to <snake-gw-devs%d> no state
block drop in quick on ! %s inet to <snake-gw-devs%d>
`, capture, i, i, capture, i, in.Lan, i)
	}
	fmt.Fprintf(&b, `pass in quick on lo0 inet to %s no state
block drop in quick on ! %s inet to %s
`, self, capture, self)
	return b.String()
}

// ownBridge: an interface macOS made for virtual machines or a shared
// connection, numbered from bridge100 on. bridge0 (Thunderbolt) and
// those the person adds in System Settings are networks like others.
func ownBridge(name string) bool {
	n, err := strconv.Atoi(strings.TrimPrefix(name, "bridge"))
	return strings.HasPrefix(name, "bridge") && err == nil && n >= 100
}

// broadcastOf is the last address of an IPv4 network.
func broadcastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b)
}

var tokenRe = regexp.MustCompile(`(?m)^Token\s*:\s*(\d+)`)

// tokenOf reads the token pfctl -E prints ("Token : 123").
func tokenOf(out string) string {
	if m := tokenRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// references reads pfctl -s References on macOS:
//
//	TOKENS:
//	PID      Process Name                 TOKEN                    TIMESTAMP
//	4635     pfctl                        15478970101416328736     0 days 00:00:00
//
// known is false for any other form.
func references(out string) (refs []pfRef, known bool) {
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "PID" || !slices.Contains(f, "TOKEN") {
			continue
		}
		known = true
		for _, row := range lines[i+1:] {
			r := strings.Fields(row)
			// pid, name (words), token, then the age. Not by position
			// (the age's form is not known for sure): every long number
			// after the pid is taken as a token of that pid; a pid and
			// token pair that is not ours never matches ours.
			if len(r) < 3 {
				continue
			}
			pid, err := strconv.Atoi(r[0])
			if err != nil {
				continue
			}
			for _, f := range r[1:] {
				if len(f) >= 10 && strings.Trim(f, "0123456789") == "" {
					refs = append(refs, pfRef{Token: f, PID: pid})
				}
			}
		}
		break
	}
	return refs, known
}

// pfRef is a pf enable reference (macOS): its token and the pid of the
// program that took it.
type pfRef struct {
	Token string `json:"token"`
	PID   int    `json:"pid"`
}

// routeFailed reads the output of macOS's route command, which exits 0
// even when the change was refused (route.tproj/route.c in Apple's
// network_cmds: main calls newroute and then exit(0)). newroute prints
// "add net DEST: gateway GW" on success and appends ": REASON" on
// failure; the routing socket write also warns "writing to routing
// socket: REASON" on standard error.
func routeFailed(out string) (failed, exists bool) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, "routing socket") || strings.Count(line, ": ") >= 2 {
			return true, strings.HasSuffix(line, "File exists")
		}
	}
	return false, false
}

// parseScutilDNS returns the real network's resolvers from the output
// of `scutil --dns`: the name servers the system asks for any name. The
// output lists the resolvers in use first, then, under "DNS
// configuration (for scoped queries)", those of each interface. A
// resolver with a "domain" line only answers for that domain (mDNS, a
// company's own names); skip lists addresses that are not the
// network's (the helper's own resolver address). When no resolver for
// all names is left, the interfaces' own are used.
func parseScutilDNS(text string, skip ...netip.Addr) []netip.Addr {
	general, scoped, _ := strings.Cut(text, "DNS configuration (for scoped queries)")
	for _, part := range []string{general, scoped} {
		var out []netip.Addr
		seen := map[netip.Addr]bool{}
		for _, block := range strings.Split(part, "\nresolver #") {
			var addrs []netip.Addr
			domain := false
			for _, line := range strings.Split(block, "\n") {
				k, v, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				k, v = strings.TrimSpace(k), strings.TrimSpace(v)
				switch {
				case k == "domain":
					domain = true
				case strings.HasPrefix(k, "nameserver["):
					// An IPv6 link-local server carries its interface.
					host, _, _ := strings.Cut(v, "%")
					if a, err := netip.ParseAddr(host); err == nil && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
						addrs = append(addrs, a.Unmap())
					}
				}
			}
			if domain {
				continue
			}
		next:
			for _, a := range addrs {
				for _, s := range skip {
					if a == s {
						continue next
					}
				}
				if !seen[a] {
					seen[a] = true
					out = append(out, a)
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}
