// Package sendon tells a browser that a page is at another site: the answer
// for the pages of redirect[mode=browser]: rules, which Snake gives itself in
// the place of the site in front.
package sendon

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Addr is what a lookup of such a site is answered with. It is of a range
// that no network uses (RFC 2544).
var Addr = netip.AddrFrom4([4]byte{198, 19, 0, 1})

const (
	// Wait is how long a browser may take to ask for a page: it opens
	// connections before it needs them.
	Wait = 30 * time.Second
	// drain is how long, and drainMax how much of, the rest of a request is
	// read after the answer.
	drain    = 2 * time.Second
	drainMax = 1 << 20
)

// Answer sends the browser at the other end of c, which asked for target (the
// path and query as it wrote them), on to the same page of the site to. The
// caller closes c.
func Answer(c net.Conn, scheme, to, target string) {
	c.SetDeadline(time.Now().Add(drain))
	fmt.Fprintf(c, "HTTP/1.1 307 Temporary Redirect\r\nLocation: %s\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		URL(scheme, to, target))
	// Closed with something unread, the answer could be lost.
	if c, ok := c.(interface{ CloseWrite() error }); ok {
		c.CloseWrite()
	}
	io.Copy(io.Discard, io.LimitReader(c, drainMax))
}

// URL is the address of a page (its path and query) at the site to.
func URL(scheme, to, target string) string {
	if a, err := netip.ParseAddr(to); err == nil && a.Is6() {
		to = "[" + to + "]"
	}
	var b strings.Builder
	for i := range len(target) { // what a header line cannot hold, or not surely
		if c := target[i]; c <= ' ' || c >= 0x7f {
			b.WriteString("%" + strings.ToUpper(strconv.FormatUint(uint64(c)|0x100, 16)[1:]))
		} else {
			b.WriteByte(c)
		}
	}
	return scheme + "://" + to + b.String()
}
