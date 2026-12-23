// Package dnslookup sends one DNS query to a chosen resolver and returns
// every record of the answer, for "Look up a name" in the apps and the DNS
// lookup of the router's Diagnostics tab.
package dnslookup

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/dns/dnsmessage"
)

// Types are the record types a lookup can ask for.
var Types = map[string]dnsmessage.Type{
	"A": dnsmessage.TypeA, "AAAA": dnsmessage.TypeAAAA, "CNAME": dnsmessage.TypeCNAME,
	"MX": dnsmessage.TypeMX, "TXT": dnsmessage.TypeTXT, "NS": dnsmessage.TypeNS,
	"SOA": dnsmessage.TypeSOA, "PTR": dnsmessage.TypePTR, "SRV": dnsmessage.TypeSRV,
	"HTTPS": dnsmessage.TypeHTTPS, "CAA": dnsmessage.Type(257),
}

// Record is one resource record of the answer.
type Record struct {
	Section string `json:"section"` // answer, authority
	Name    string `json:"name"`
	Type    string `json:"type"`
	TTL     uint32 `json:"ttl"`
	Data    string `json:"data"`
}

// Result is the outcome of a lookup.
type Result struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Server is the resolver that was asked.
	Server string `json:"server,omitempty"`
	// Via is where the question went: "direct", a tunnel's id, or
	// "block" when Snake answered it itself.
	Via string `json:"via,omitempty"`
	// PolicyName is the policy that chose the way.
	PolicyName string `json:"policy_name,omitempty"`
	Rcode      string `json:"rcode,omitempty"`
	// TookMs is how long the lookup took, including a TCP retry, or
	// until it failed.
	TookMs  float64  `json:"took_ms"`
	TCP     bool     `json:"tcp,omitempty"` // the UDP answer was truncated
	Records []Record `json:"records"`
	// Cut: the answer has more than Records holds, or a part that cannot
	// be read.
	Cut   bool   `json:"cut,omitempty"`
	Error string `json:"error,omitempty"`
}

// Asker sends a question to a resolver and returns the answer; network is
// "udp" or "tcp".
type Asker func(ctx context.Context, network string, q []byte) ([]byte, error)

// Server reads a resolver's address: an IP address with or without a
// port, 53 by default; IPv6 with or without brackets. Not a name: that
// would need a lookup of its own.
func Server(s string) (netip.AddrPort, error) {
	s = strings.TrimSpace(s)
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("the DNS server must be an IP address, not %q", s)
		}
		ap = netip.AddrPortFrom(a, 53)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, errors.New("0 is not a port")
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

// QueryName is the name to ask for: an IP address becomes its reverse
// (in-addr.arpa / ip6.arpa) name, and the type PTR.
func QueryName(name, typ string) (string, string) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	a, err := netip.ParseAddr(name)
	if err != nil {
		return strings.ToLower(name), typ
	}
	a = a.Unmap()
	var b strings.Builder
	if a.Is4() {
		v := a.As4()
		fmt.Fprintf(&b, "%d.%d.%d.%d.in-addr.arpa", v[3], v[2], v[1], v[0])
	} else {
		v := a.As16()
		for i := 15; i >= 0; i-- {
			fmt.Fprintf(&b, "%x.%x.", v[i]&0xf, v[i]>>4)
		}
		b.WriteString("ip6.arpa")
	}
	return b.String(), "PTR"
}

// nameMax is the longest name DNS has, written with dots.
const nameMax = 253

// Lookup asks for the records of the given type of name, over UDP and
// again over TCP when the answer was cut short.
func Lookup(ctx context.Context, ask Asker, name, typ string) Result {
	typ = strings.ToUpper(strings.TrimSpace(typ))
	if typ == "" {
		typ = "A"
	}
	name, typ = QueryName(name, typ)
	res := Result{Name: name, Type: typ, Records: []Record{}}
	t, ok := Types[typ]
	if !ok {
		res.Error = fmt.Sprintf("%q is not a kind of record Snake can ask for", typ)
		return res
	}
	odd := func(r rune) bool { return r > unicode.MaxASCII || r <= ' ' || r == 0x7f }
	qn, err := dnsmessage.NewName(name + ".")
	if err != nil || name == "" || len(name) > nameMax || strings.ContainsFunc(name, odd) {
		res.Error = "this is not a name DNS can look up"
		return res
	}
	var id [2]byte
	rand.Read(id[:])
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qn, Type: t, Class: dnsmessage.ClassINET}},
	}
	// EDNS0 for answers over 512 bytes.
	var opt dnsmessage.ResourceHeader
	_ = opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	q.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	buf, err := q.Pack()
	if err != nil { // an empty or too long part
		res.Error = "this is not a name DNS can look up"
		return res
	}
	start := time.Now()
	var resp []byte
	resp, err = ask(ctx, "udp", buf)
	if err == nil && len(resp) > 2 && resp[2]&0x02 != 0 { // cut short
		res.TCP = true
		resp, err = ask(ctx, "tcp", buf)
	}
	res.TookMs = float64(time.Since(start).Microseconds()) / 1000
	if err == nil && !answers(resp, buf) {
		err = errors.New("the answer is to another question")
	}
	if err != nil {
		res.Error = err.Error()
		if ne := net.Error(nil); ctx.Err() != nil || errors.As(err, &ne) && ne.Timeout() {
			res.Error = "no answer in time"
		}
		return res
	}
	res.Rcode = rcode(dnsmessage.RCode(resp[3] & 0x0f))
	res.Records, res.Cut = records(resp)
	return res
}

// Over asks over connections that dial opens to the resolver.
func Over(dial func(ctx context.Context, network string) (net.Conn, error)) Asker {
	return func(ctx context.Context, network string, q []byte) ([]byte, error) {
		c, err := dial(ctx, network)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		defer context.AfterFunc(ctx, func() { c.Close() })()
		if d, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(d)
		}
		if network == "tcp" {
			b := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(q)), uint16(len(q)))
			if _, err := c.Write(append(b, q...)); err != nil {
				return nil, err
			}
			var l [2]byte
			if _, err := io.ReadFull(c, l[:]); err != nil {
				return nil, err
			}
			resp := make([]byte, binary.BigEndian.Uint16(l[:]))
			_, err := io.ReadFull(c, resp)
			return resp, err
		}
		return overUDP(ctx, c, q)
	}
}

func overUDP(ctx context.Context, c net.Conn, q []byte) ([]byte, error) {
	resp := make([]byte, 65535)
	end, ends := ctx.Deadline()
	for {
		// Again when nothing came: a datagram can get lost.
		if _, err := c.Write(q); err != nil {
			return nil, err
		}
		again := time.Now().Add(resend)
		last := ends && !again.Before(end)
		if last {
			again = end
		}
		_ = c.SetReadDeadline(again)
		for {
			n, err := c.Read(resp)
			if err != nil {
				if ne := net.Error(nil); !last && ctx.Err() == nil && errors.As(err, &ne) && ne.Timeout() {
					break
				}
				return nil, err
			}
			if answers(resp[:n], q) {
				return resp[:n], nil
			} // else a stray datagram: wait for ours
		}
	}
}

// resend is how long to wait before a question is sent again.
var resend = 2 * time.Second

func typeName(t dnsmessage.Type) string {
	for k, v := range Types {
		if v == t {
			return k
		}
	}
	if s := t.String(); strings.HasPrefix(s, "Type") {
		return s[4:]
	}
	return "TYPE" + strconv.Itoa(int(t)) // RFC 3597
}

func rcode(r dnsmessage.RCode) string {
	switch r {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	}
	return "RCODE" + strconv.Itoa(int(r))
}
