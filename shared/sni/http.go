package sni

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// maxHead bounds what is read of a request before its end is known.
const maxHead = 64 << 10

// Request is what a request for a web page asks for.
type Request struct {
	// Host is the site it names, without a port ("" when it names none).
	Host string
	// Target is the path and query, as they were written.
	Target string
	// Absolute: it was a whole address, as programs ask a proxy.
	Absolute bool
}

// Head reads a request's head at the beginning of b. whole: its end is there.
// ok: it is one.
func Head(b []byte) (r Request, ok, whole bool) {
	if whole = bytes.Contains(b, []byte("\r\n\r\n")) || bytes.Contains(b, []byte("\n\n")); whole {
		r, ok = parseRequest(b)
	}
	return r, ok, whole
}

// HTTP reads the start of a program's connection, for at most wait, up to the
// end of its first request's head. ok: there was one. The connection is
// returned with nothing of it missing.
func HTTP(c net.Conn, wait time.Duration) (_ Request, ok bool, _ net.Conn) {
	c.SetReadDeadline(time.Now().Add(wait))
	defer c.SetReadDeadline(time.Time{})
	var got []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		seen := max(len(got)-3, 0)
		got = append(got, buf[:n]...)
		whole := bytes.Contains(got[seen:], []byte("\r\n\r\n")) || bytes.Contains(got[seen:], []byte("\n\n"))
		var t net.Error
		late := errors.As(err, &t) && t.Timeout()
		if late {
			err = nil
		}
		if err == nil && !late && !whole && len(got) < maxHead {
			continue
		}
		r, ok := Request{}, false
		if whole {
			r, ok = parseRequest(got)
		}
		return r, ok, &stream{Conn: c, got: got, err: err}
	}
}

// parseRequest reads a request's head (RFC 9112, 3 and 5). The target is not
// looked into: browsers send what a stricter reader refuses or would write
// another way, such as /100% or /a|b%2Fc.
func parseRequest(head []byte) (r Request, ok bool) {
	lines := strings.Split(string(head), "\n")
	first := strings.Split(strings.TrimSuffix(lines[0], "\r"), " ")
	if len(first) != 3 || first[0] == "" || !strings.HasPrefix(first[2], "HTTP/1.") {
		return r, false
	}
	host, seen := "", false
	for _, l := range lines[1:] {
		if l = strings.TrimSuffix(l, "\r"); l == "" {
			break
		}
		if k, v, _ := strings.Cut(l, ":"); strings.EqualFold(k, "host") {
			if seen {
				return r, false // which one?
			}
			host, seen = strings.Trim(v, " \t"), true
		}
	}
	r.Target = first[1]
	if scheme, rest, abs := strings.Cut(r.Target, "://"); abs && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) {
		// The whole address: its host counts, not the other.
		end := strings.IndexAny(rest, "/?#")
		if end < 0 {
			end = len(rest)
		}
		host, r.Target, r.Absolute = rest[:end], rest[end:], true
	}
	if r.Target == "*" || r.Target == "" {
		r.Target = "/"
	} else if r.Target[0] == '?' {
		r.Target = "/" + r.Target
	}
	if r.Target[0] != '/' {
		return Request{}, false
	}
	r.Host = hostOf(host)
	return r, true
}

// hostOf is a host without its port, or "" when it is none.
func hostOf(h string) string {
	if a, err := netip.ParseAddrPort(h); err == nil {
		return a.Addr().Unmap().String()
	}
	if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return a.Unmap().String()
	}
	h, _, _ = strings.Cut(h, ":")
	if h = strings.TrimSuffix(strings.ToLower(h), "."); !validHost(h) {
		return ""
	}
	return h
}
