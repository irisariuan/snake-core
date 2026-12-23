package sni

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// maxHead bounds what is read of a request before its Host is known.
const maxHead = 64 << 10

// HTTP is TCP for a program that asks for a web page unencrypted: the host
// its request names.
func HTTP(c net.Conn) (string, net.Conn) {
	c.SetReadDeadline(time.Now().Add(maxWait))
	defer c.SetReadDeadline(time.Time{})
	var got []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		var t net.Error
		late := errors.As(err, &t) && t.Timeout()
		if late {
			err = nil
		}
		if err != nil || late || len(got) >= maxHead || bytes.Contains(got, []byte("\r\n\r\n")) || bytes.Contains(got, []byte("\n\n")) {
			return hostOf(got), &stream{Conn: c, got: got, err: err}
		}
	}
}

// hostOf is the host that the request in head is for, without its port.
func hostOf(head []byte) string {
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		return ""
	}
	h := r.Host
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
