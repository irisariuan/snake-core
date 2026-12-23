package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/platform"
)

// Tunnel servers given by name are looked up outside the capture.
//
// The system resolver cannot be used for that: the routes send every
// lookup into the virtual interface, the helper opens its tunnels before
// it starts reading that interface (so nothing slips out unrouted while
// it starts), and on a later change the lookup would be decided by
// policies whose tunnels are being restarted. These lookups go straight
// to the resolvers in /etc/resolv.conf through the real network
// (DialDirect).

// directResolver returns a resolver whose queries leave through the real
// network.
func (d *Daemon) directResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (c net.Conn, err error) {
			defer caught(d.logf, "looking up a server", &err) // the resolver's own goroutine
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return nil, err
			}
			// Where the app tells the resolvers (phones have no
			// /etc/resolv.conf), ask those.
			if rs, ok := d.sys.(platform.ResolverSource); ok {
				all := rs.Resolvers()
				if len(all) == 0 {
					return nil, errors.New("this network has no resolver")
				}
				ap = netip.AddrPortFrom(all[int(d.resolverTurn.Add(1)%uint32(len(all)))].Unmap(), 53)
			}
			return d.sys.DialDirect(ctx, network, ap)
		},
	}
}

// lookup returns one address of a tunnel server, IPv4 first: a server
// reached over IPv6 needs an IPv6 gateway, which fewer networks have.
func (d *Daemon) lookup(ctx context.Context, host string) (netip.Addr, error) {
	addrs, err := d.directResolver().LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	return pickAddr(addrs, host)
}

// lookupAll returns every address of a host, IPv4 first.
func (d *Daemon) lookupAll(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := d.directResolver().LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return ipv4First(addrs), nil
}

func ipv4First(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, len(addrs))
	for i, a := range addrs {
		out[i] = a.Unmap()
	}
	slices.SortStableFunc(out, func(a, b netip.Addr) int { return a.BitLen() - b.BitLen() })
	return out
}

func pickAddr(addrs []netip.Addr, host string) (netip.Addr, error) {
	for _, a := range addrs {
		if a.Unmap().Is4() {
			return a.Unmap(), nil
		}
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("no address for %s", host)
	}
	return addrs[0], nil
}

// resolveRemotes replaces the host names of an OpenVPN profile's remote
// lines with addresses looked up by lookup, so the OpenVPN library does
// not have to look them up itself (it would ask the system resolver).
// A name that cannot be looked up is left as it is.
//
//	remote vpn.example.com 1194 udp  ->  remote 203.0.113.7 1194 udp
func resolveRemotes(ctx context.Context, profile string, lookup func(context.Context, string) (netip.Addr, error)) string {
	lines := strings.Split(profile, "\n")
	cache := map[string]string{}
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "remote" {
			continue
		}
		host := f[1]
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		ip, ok := cache[host]
		if !ok {
			if a, err := lookup(ctx, host); err == nil {
				ip = a.String()
			}
			cache[host] = ip
		}
		if ip == "" {
			continue
		}
		// Keep the line's own spacing and anything after the host.
		after := strings.Index(line, "remote") + len("remote")
		at := after + strings.Index(line[after:], host)
		lines[i] = line[:at] + ip + line[at+len(host):]
	}
	return strings.Join(lines, "\n")
}
