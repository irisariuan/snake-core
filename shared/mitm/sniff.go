package mitm

import (
	"bytes"
	"crypto/tls"
	"net"
	"regexp"
	"time"
)

// AppConn is the app's end of an intercepted connection: a *tls.Conn, or what
// Sniff made of one.
type AppConn interface {
	net.Conn
	CloseWrite() error
	NetConn() net.Conn
}

const (
	// sniffFor is how long an app that said nothing may take to say what it
	// speaks. One that waits for the site to speak first waits that long.
	sniffFor = time.Second
	sniffMax = 64 << 10 // of its first line
)

var asksHTTP = regexp.MustCompile(`^[!-~]+ [^ \r\n]+ HTTP/1\.[01]\r?\n`)

// Sniff finds out whether an app that did not say what it speaks (no ALPN,
// as many programs do for a WebSocket) speaks HTTP/1.1. What it read of the
// app's first line comes again from the connection it returns.
func Sniff(app *tls.Conn) (c AppConn, isHTTP bool) {
	defer app.SetReadDeadline(time.Time{})
	if app.SetReadDeadline(time.Now().Add(sniffFor)) != nil {
		return app, false
	}
	var b []byte
	piece := make([]byte, 4<<10)
	for len(b) < sniffMax {
		n, err := app.Read(piece)
		b = append(b, piece[:n]...)
		if bytes.IndexByte(b, '\n') >= 0 {
			isHTTP = asksHTTP.Match(b)
			break
		}
		// After a read that took too long the next one goes on as if nothing
		// was; any other error comes again.
		if err != nil || !begins(b) {
			break
		}
	}
	if len(b) == 0 {
		return app, false
	}
	return &sniffed{app, b}, isHTTP
}

// begins reports whether b can be the start of a request: nothing binary.
func begins(b []byte) bool {
	return !bytes.ContainsFunc(b, func(r rune) bool { return r < ' ' && r != '\r' })
}

// sniffed gives first again.
type sniffed struct {
	*tls.Conn
	first []byte
}

func (s *sniffed) Read(p []byte) (int, error) {
	if len(s.first) == 0 {
		return s.Conn.Read(p)
	}
	n := copy(p, s.first)
	if s.first = s.first[n:]; len(s.first) == 0 {
		s.first = nil
	}
	return n, nil
}
