package engine

import (
	"context"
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
// dial could leave directly there.) server is the resolver to ask.
func (e *Engine) DialOwn(ctx context.Context, server netip.AddrPort, host string, port uint16) (net.Conn, error) {
	ips := []netip.Addr{}
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = append(ips, ip)
	} else {
		r := net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return e.ownDNS(server), nil }}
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
		f := decide.Flow{Names: []string{host}, Dst: dst.Addr(), Network: "tcp", Port: port}
	again:
		r := e.planWait(f)
		rec := Record{Time: time.Now(), Network: "tcp", Dst: dst.String(), Name: host, Verdict: r.v, Via: r.via, Elsewhere: r.elsewhere}
		if r.via == "block" || dst.Addr() == standIn {
			rec.Via = "block"
			e.record(rec)
			if first == nil {
				first = fmt.Errorf("the policy %q blocks %s", r.v.PolicyName, host)
			}
			continue
		}
		c, via, straight, err := e.dial(ctx, r, "tcp", dst)
		if err != nil && r.assumed && ctx.Err() == nil {
			f.NotYes = notYes(f.NotYes, r)
			goto again
		}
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

// ownDNS is a connection to the resolver server for net.Resolver, whose
// lookups are answered by resolve, as those of the programs are.
func (e *Engine) ownDNS(server netip.AddrPort) net.Conn {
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
	return out
}

// AskOwn sends a DNS question of the helper's own where the policies send
// a lookup of a program that is not known, and returns the answer (nil:
// none) with the lookup's record. server is the resolver to ask, network
// "udp" or "tcp".
func (e *Engine) AskOwn(ctx context.Context, server netip.AddrPort, network string, q []byte) ([]byte, Record) {
	return e.answer(ctx, config.App{}, server, network, q)
}
