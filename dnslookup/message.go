package dnslookup

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// An answer is read here record by record, so that one record that cannot
// be read does not lose the others: package dnsmessage refuses a whole
// message for a dot inside a label, which the mailbox of an SOA record
// may have (RFC 1035, 5.1).

// The most of an answer that is shown. One of 64 KB can hold thousands of
// long names in few bytes.
const (
	recordsMax = 200
	textMax    = 64 << 10
)

const headerLen = 12

var errShort = errors.New("the message ends too early")

// answers reports whether b is an answer to the question q, which has
// one question.
func answers(b, q []byte) bool {
	if len(b) < headerLen || b[0] != q[0] || b[1] != q[1] || b[2]&0x80 == 0 {
		return false
	}
	// A server that could not read the question may leave it out.
	if binary.BigEndian.Uint16(b[4:]) == 0 {
		return true
	}
	end := headerLen + bytes.IndexByte(q[headerLen:], 0) + 1
	return len(b) >= end+4 && bytes.EqualFold(b[headerLen:end], q[headerLen:end]) && bytes.Equal(b[end:end+4], q[end:end+4])
}

// records reads the records of an answer, and whether there is more.
func records(b []byte) (out []Record, cut bool) {
	out = []Record{}
	off := headerLen
	for range binary.BigEndian.Uint16(b[4:]) {
		_, next, err := name(b, off)
		if err != nil || next+4 > len(b) {
			return out, true
		}
		off = next + 4
	}
	text := 0
	for i, section := range []string{"answer", "authority"} {
		for range binary.BigEndian.Uint16(b[6+2*i:]) {
			owner, next, err := name(b, off)
			if err != nil || next+10 > len(b) {
				return out, true
			}
			h := b[next : next+10]
			start := next + 10
			off = start + int(binary.BigEndian.Uint16(h[8:]))
			if off > len(b) {
				return out, true
			}
			t := dnsmessage.Type(binary.BigEndian.Uint16(h))
			if t == dnsmessage.TypeOPT {
				continue
			}
			r := Record{Section: section, Name: owner, Type: typeName(t), TTL: binary.BigEndian.Uint32(h[4:]), Data: data(b, t, start, off)}
			text += len(r.Name) + len(r.Data)
			if len(out) == recordsMax || text > textMax {
				return out, true
			}
			out = append(out, r)
		}
	}
	return out, false
}

// name reads the name at off, written with dots and without the last one
// ("." for the root), and returns where the bytes after it start.
func name(b []byte, off int) (string, int, error) {
	var s strings.Builder
	next := -1
	for size, jumps := 0, 0; ; {
		if off >= len(b) {
			return "", 0, errShort
		}
		n := int(b[off])
		off++
		switch {
		case n == 0:
			if next < 0 {
				next = off
			}
			if s.Len() == 0 {
				return ".", next, nil
			}
			return s.String(), next, nil
		case n&0xc0 == 0xc0:
			if off >= len(b) {
				return "", 0, errShort
			}
			if next < 0 {
				next = off + 1
			}
			if jumps++; jumps > 20 {
				return "", 0, errors.New("a name that has no end")
			}
			off = (n&0x3f)<<8 | int(b[off])
		case n > 63 || off+n > len(b):
			return "", 0, errShort
		default:
			if size += n + 1; size > 255 {
				return "", 0, errors.New("a name that is too long")
			}
			if s.Len() > 0 {
				s.WriteByte('.')
			}
			for _, c := range b[off : off+n] {
				switch {
				case c == '.' || c == '\\':
					s.WriteByte('\\')
					s.WriteByte(c)
				case c <= ' ' || c >= 0x7f:
					fmt.Fprintf(&s, "\\%03d", c)
				default:
					s.WriteByte(c)
				}
			}
			off += n
		}
	}
}

// data writes what a record says, b[off:end].
func data(b []byte, t dnsmessage.Type, off, end int) string {
	raw := b[off:end]
	// Names of the record, which may point into the rest of the message.
	names := func(off, n int) (string, int, bool) {
		var out []string
		for range n {
			s, next, err := name(b, off)
			if err != nil || next > end {
				return "", 0, false
			}
			out, off = append(out, s), next
		}
		return strings.Join(out, " "), off, true
	}
	switch t {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA:
		if a, ok := netip.AddrFromSlice(raw); ok && a.Is4() == (t == dnsmessage.TypeA) {
			return a.String()
		}
	case dnsmessage.TypeCNAME, dnsmessage.TypeNS, dnsmessage.TypePTR:
		if s, _, ok := names(off, 1); ok {
			return s
		}
	case dnsmessage.TypeMX:
		if len(raw) > 2 {
			if s, _, ok := names(off+2, 1); ok {
				return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(raw), s)
			}
		}
	case dnsmessage.TypeSRV:
		if len(raw) > 6 {
			if s, _, ok := names(off+6, 1); ok {
				return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(raw), binary.BigEndian.Uint16(raw[2:]), binary.BigEndian.Uint16(raw[4:]), s)
			}
		}
	case dnsmessage.TypeSOA:
		if s, next, ok := names(off, 2); ok && next+20 == end {
			for i := range 5 {
				s += " " + strconv.FormatUint(uint64(binary.BigEndian.Uint32(b[next+4*i:])), 10)
			}
			return s
		}
	case dnsmessage.TypeTXT:
		var out []string
		v := raw
		for len(v) > 0 && len(v) > int(v[0]) {
			out = append(out, strconv.Quote(string(v[1:1+int(v[0])])))
			v = v[1+int(v[0]):]
		}
		if len(v) == 0 {
			return strings.Join(out, " ")
		}
	case dnsmessage.TypeHTTPS, dnsmessage.TypeSVCB:
		if len(raw) > 2 {
			if s, next, ok := names(off+2, 1); ok {
				if p, ok := params(b[next:end]); ok {
					return fmt.Sprintf("%d %s%s", binary.BigEndian.Uint16(raw), s, p)
				}
			}
		}
	case Types["CAA"]:
		if s, ok := caa(raw); ok {
			return s
		}
	}
	return fmt.Sprintf("\\# %d %x", len(raw), raw) // RFC 3597
}

// params writes the parameters of an HTTPS or SVCB record as RFC 9460 does.
func params(b []byte) (string, bool) {
	var out strings.Builder
	for len(b) > 0 && out.Len() <= textMax { // records cuts it anyway
		if len(b) < 4 || len(b) < 4+int(binary.BigEndian.Uint16(b[2:])) {
			return "", false
		}
		key, v := dnsmessage.SVCParamKey(binary.BigEndian.Uint16(b)), b[4:4+int(binary.BigEndian.Uint16(b[2:]))]
		b = b[4+len(v):]
		switch key {
		case dnsmessage.SVCParamALPN:
			var ids []string
			for len(v) > 0 && len(v) > int(v[0]) {
				ids = append(ids, string(v[1:1+int(v[0])]))
				v = v[1+int(v[0]):]
			}
			out.WriteString(" alpn=" + strconv.Quote(strings.Join(ids, ",")))
		case dnsmessage.SVCParamNoDefaultALPN:
			out.WriteString(" no-default-alpn")
		case dnsmessage.SVCParamPort:
			if len(v) == 2 {
				fmt.Fprintf(&out, " port=%d", binary.BigEndian.Uint16(v))
			}
		case dnsmessage.SVCParamIPv4Hint:
			out.WriteString(" ipv4hint=" + hints(v, 4))
		case dnsmessage.SVCParamIPv6Hint:
			out.WriteString(" ipv6hint=" + hints(v, 16))
		case dnsmessage.SVCParamECH:
			out.WriteString(" ech=" + base64.StdEncoding.EncodeToString(v))
		default:
			fmt.Fprintf(&out, " key%d=%s", uint16(key), strconv.Quote(string(v)))
		}
	}
	return out.String(), true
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
