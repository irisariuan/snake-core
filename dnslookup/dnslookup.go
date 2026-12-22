// Package dnslookup sends one DNS query to a chosen resolver and returns
// every record of the answer, for the apps' "Look up a name".
package dnslookup

import (
	"context"
	"crypto/rand"
	"encoding/base64"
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
	Error   string   `json:"error,omitempty"`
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
	try := func(network string) (*dnsmessage.Message, error) {
		b, err := ask(ctx, network, buf)
		if err != nil {
			return nil, err
		}
		return parse(b, q)
	}
	resp, err := try("udp")
	if err == nil && resp.Truncated {
		res.TCP = true
		resp, err = try("tcp")
	}
	res.TookMs = float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		res.Error = err.Error()
		if ne := net.Error(nil); ctx.Err() != nil || errors.As(err, &ne) && ne.Timeout() {
			res.Error = "no answer in time"
		}
		return res
	}
	res.Rcode = rcode(resp.RCode)
	add := func(sec string, rs []dnsmessage.Resource) {
		for _, r := range rs {
			if r.Header.Type == dnsmessage.TypeOPT {
				continue
			}
			res.Records = append(res.Records, Record{Section: sec, Name: host(r.Header.Name),
				Type: typeName(r.Header.Type), TTL: r.Header.TTL, Data: data(r.Body)})
		}
	}
	add("answer", resp.Answers)
	add("authority", resp.Authorities)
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

// answers reports whether b is an answer to the question q.
func answers(b, q []byte) bool {
	var m dnsmessage.Message
	if m.Unpack(q) != nil {
		return false
	}
	_, err := parse(b, m)
	return err == nil
}

// resend is how long to wait before a question is sent again.
var resend = 2 * time.Second

func parse(b []byte, q dnsmessage.Message) (*dnsmessage.Message, error) {
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		return nil, err
	}
	if m.ID != q.ID || !m.Response {
		return nil, errors.New("the answer is to another question")
	}
	// A server that could not read the question may leave it out.
	if len(m.Questions) > 0 {
		a, b := m.Questions[0], q.Questions[0]
		if a.Type != b.Type || !strings.EqualFold(a.Name.String(), b.Name.String()) {
			return nil, errors.New("the answer is to another question")
		}
	}
	return &m, nil
}

func typeName(t dnsmessage.Type) string {
	for k, v := range Types {
		if v == t {
			return k
		}
	}
	return strings.TrimPrefix(t.String(), "Type")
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

func host(n dnsmessage.Name) string { return strings.TrimSuffix(n.String(), ".") }

func data(b dnsmessage.ResourceBody) string {
	switch r := b.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(r.A).String()
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(r.AAAA).String()
	case *dnsmessage.CNAMEResource:
		return host(r.CNAME)
	case *dnsmessage.NSResource:
		return host(r.NS)
	case *dnsmessage.PTRResource:
		return host(r.PTR)
	case *dnsmessage.MXResource:
		return fmt.Sprintf("%d %s", r.Pref, host(r.MX))
	case *dnsmessage.SRVResource:
		return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, host(r.Target))
	case *dnsmessage.TXTResource:
		q := make([]string, len(r.TXT))
		for i, s := range r.TXT {
			q[i] = strconv.Quote(s)
		}
		return strings.Join(q, " ")
	case *dnsmessage.SOAResource:
		return fmt.Sprintf("%s %s %d %d %d %d %d", host(r.NS), host(r.MBox), r.Serial, r.Refresh, r.Retry, r.Expire, r.MinTTL)
	case *dnsmessage.HTTPSResource:
		return svcb(&r.SVCBResource)
	case *dnsmessage.SVCBResource:
		return svcb(r)
	case *dnsmessage.UnknownResource:
		if r.Type == Types["CAA"] {
			if s, ok := caa(r.Data); ok {
				return s
			}
		}
		return fmt.Sprintf("\\# %d %x", len(r.Data), r.Data)
	}
	return ""
}

// svcb writes an HTTPS or SVCB record as RFC 9460 does.
func svcb(r *dnsmessage.SVCBResource) string {
	target := host(r.Target)
	if target == "" {
		target = "."
	}
	out := fmt.Sprintf("%d %s", r.Priority, target)
	for _, p := range r.Params {
		v := p.Value
		switch p.Key {
		case dnsmessage.SVCParamALPN:
			var ids []string
			for len(v) > 0 && len(v) > int(v[0]) {
				ids = append(ids, string(v[1:1+int(v[0])]))
				v = v[1+int(v[0]):]
			}
			out += " alpn=" + strconv.Quote(strings.Join(ids, ","))
		case dnsmessage.SVCParamNoDefaultALPN:
			out += " no-default-alpn"
		case dnsmessage.SVCParamPort:
			if len(v) == 2 {
				out += fmt.Sprintf(" port=%d", binary.BigEndian.Uint16(v))
			}
		case dnsmessage.SVCParamIPv4Hint:
			out += " ipv4hint=" + hints(v, 4)
		case dnsmessage.SVCParamIPv6Hint:
			out += " ipv6hint=" + hints(v, 16)
		case dnsmessage.SVCParamECH:
			out += " ech=" + base64.StdEncoding.EncodeToString(v)
		default:
			out += fmt.Sprintf(" key%d=%s", uint16(p.Key), strconv.Quote(string(v)))
		}
	}
	return out
}

func hints(v []byte, size int) string {
	var out []string
	for ; len(v) >= size; v = v[size:] {
		a, _ := netip.AddrFromSlice(v[:size])
		out = append(out, a.String())
	}
	return strings.Join(out, ",")
}

// caa writes a CAA record as RFC 8659 does: flags, a tag and its value.
func caa(b []byte) (string, bool) {
	if len(b) < 2 || len(b) < 2+int(b[1]) {
		return "", false
	}
	n := 2 + int(b[1])
	return fmt.Sprintf("%d %s %s", b[0], strings.Trim(strconv.Quote(string(b[2:n])), `"`), strconv.Quote(string(b[n:]))), true
}
