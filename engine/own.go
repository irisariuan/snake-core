package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
)

// DialOwn opens a TCP connection of the helper's own to host, a name or
// an address. It goes where the policies send a connection of a program
// that is not known, as does the lookup of the name: a policy for all
// traffic takes it through its tunnel, kill switch included. (The
// helper's sockets do not pass the capture on every system, so a plain
// dial could leave directly there.)
func (e *Engine) DialOwn(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ips := []netip.Addr{}
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = append(ips, ip)
	} else {
		r := net.Resolver{PreferGo: true, Dial: e.dialOwnDNS}
		// IPv4 first: more networks and tunnels carry it.
		v4, err := r.LookupNetIP(ctx, "ip4", host+".")
		v6, _ := r.LookupNetIP(ctx, "ip6", host+".")
		if ips = append(v4, v6...); len(ips) == 0 {
			return nil, err
		}
	}
	var first error // the IPv4 address says more than a missing IPv6 network
	for _, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dst := netip.AddrPortFrom(ip.Unmap(), port)
		r := e.planWait(decide.Flow{Names: []string{host}, Dst: dst.Addr(), Network: "tcp", Port: port})
		rec := Record{Time: time.Now(), Network: "tcp", Dst: dst.String(), Name: host, Verdict: r.v, Via: r.via}
		if r.via == "block" {
			e.record(rec)
			if first == nil {
				first = fmt.Errorf("the policy %q blocks %s", r.v.PolicyName, host)
			}
			continue
		}
		c, via, straight, err := e.dial(ctx, r, "tcp", dst)
		rec.Via, rec.Straight = via, straight
		if err != nil {
			rec.Error = err.Error()
		}
		e.record(rec)
		if err == nil {
			return c, nil
		}
		if first == nil {
			first = err
		}
	}
	return nil, first
}

// dialOwnDNS is a connection to a resolver for net.Resolver whose lookups
// are answered by resolve, as those of the programs are. address is the
// resolver the system names.
func (e *Engine) dialOwnDNS(_ context.Context, _, address string) (net.Conn, error) {
	server, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	if len(e.virtual) > 0 { // phones have no list of resolvers to read
		server = netip.AddrPortFrom(e.virtual[0], 53)
	}
	if m, ok := e.plat.(interface {
		RealResolver(netip.AddrPort) netip.AddrPort
	}); ok {
		server = m.RealResolver(server)
	}
	server, ok := e.resolver(server)
	if !ok {
		return nil, errors.New("this network has no resolver")
	}
	// Not a net.PacketConn, so net.Resolver sends a length before each
	// message, as over TCP.
	in, out := net.Pipe()
	go func() {
		defer in.Close()
		var n [2]byte
		if _, err := io.ReadFull(in, n[:]); err != nil {
			return
		}
		q := make([]byte, int(n[0])<<8|int(n[1]))
		if _, err := io.ReadFull(in, q); err != nil {
			return
		}
		if resp := e.resolve(config.App{}, server, "udp", q); resp != nil {
			in.Write(append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...))
		}
	}()
	return out, nil
}
