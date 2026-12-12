package platform

import (
	"net/netip"
	"strings"
)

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
