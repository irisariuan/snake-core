package mitm

import (
	"bytes"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/sni"
)

// AppConn is one end of an intercepted connection: a *tls.Conn, or what
// Sniff made of one.
type AppConn interface {
	net.Conn
	CloseWrite() error
	NetConn() net.Conn
}

const (
	// firstLine is how long the first line of a request may take from its
	// first letter: until it is there, the site gets nothing of it.
	firstLine = 10 * time.Second
	sniffMax  = 64 << 10 // of the first line
)

// The requests an app is known by. CONNECT is not one of them: what follows
// its answer is not HTTP. An app that begins with an empty line, which some
// servers put up with, is not recognised either.
var methods = [...]string{"GET ", "HEAD ", "POST ", "PUT ", "PATCH ", "DELETE ", "OPTIONS "}

// Sniff finds out whether an app that did not say what it speaks (no ALPN,
// as many programs do for a WebSocket) speaks HTTP/1.1. It waits as long as
// neither side says anything; when the site speaks first or ends the
// connection, it is something else. What it read comes again from the
// connections it returns. site may be nil. talks is called when the app has
// said something, and may be nil; said reports that too.
func Sniff(app, site *tls.Conn, talks func()) (a, s AppConn, isHTTP, said bool) {
	look := func(b []byte) (is, enough bool) {
		if end := bytes.IndexByte(b, '\n'); end >= 0 {
			return request(b[:end]), true
		}
		return false, !begins(b)
	}
	var there net.Conn
	if site != nil {
		there = site
	}
	fromApp, fromSite, isHTTP, said := sniff(app, there, talks, look)
	a = app
	if len(fromApp) > 0 {
		a = &sniffed{app, fromApp}
	}
	if site != nil {
		s = site
		if len(fromSite) > 0 {
			s = &sniffed{site, fromSite}
		}
	}
	return a, s, isHTTP, said
}

// SniffPlain is Sniff for a connection without TLS, and reads up to the end of
// the first request's head. ok: there was one, whatever its method.
func SniffPlain(app, site net.Conn) (r sni.Request, ok bool, a, s net.Conn) {
	look := func(b []byte) (is, enough bool) {
		end := bytes.IndexByte(b, '\n')
		if end < 0 {
			return false, !word(b)
		}
		if !version(bytes.TrimSuffix(b[:end], []byte("\r"))) {
			return false, true
		}
		r, is, enough = sni.Head(b)
		return is, enough
	}
	fromApp, fromSite, ok, _ := sniff(app, site, nil, look)
	a, s = app, site
	if len(fromApp) > 0 {
		a = &started{app, fromApp}
	}
	if len(fromSite) > 0 {
		s = &started{site, fromSite}
	}
	return r, ok, a, s
}

// word reports whether b can be the start of a request with any method.
func word(b []byte) bool {
	for i, c := range b {
		if c == ' ' {
			return i > 0
		}
		if i == 20 || (c < 'A' || c > 'Z') && c != '-' {
			return false
		}
	}
	return true
}

func version(line []byte) bool {
	return bytes.HasSuffix(line, []byte(" HTTP/1.1")) || bytes.HasSuffix(line, []byte(" HTTP/1.0"))
}

// sniff reads what the app says until look has seen enough of it, and returns
// it with what the site said meanwhile. site may be nil.
func sniff(app, site net.Conn, talks func(), look func(b []byte) (is, enough bool)) (b, first []byte, is, said bool) {
	var mu sync.Mutex
	var siteFirst, interrupted bool
	past := time.Unix(1, 0)
	heard := make(chan []byte, 1)
	if site != nil {
		go func() {
			b := make([]byte, 4<<10)
			n, _ := site.Read(b)
			mu.Lock()
			if n > 0 || !interrupted {
				siteFirst = true
				app.SetReadDeadline(past)
			}
			mu.Unlock()
			heard <- b[:n]
		}()
	}

	piece := make([]byte, 4<<10)
	for len(b) < sniffMax {
		n, err := app.Read(piece)
		if n > 0 && !said {
			said = true
			if talks != nil {
				talks()
			}
			mu.Lock()
			if !siteFirst {
				app.SetReadDeadline(time.Now().Add(firstLine))
			}
			mu.Unlock()
		}
		b = append(b, piece[:n]...)
		var enough bool
		// After a read that was interrupted the next one goes on as if
		// nothing was; any other error comes again.
		if is, enough = look(b); enough || err != nil {
			break
		}
	}

	if site != nil {
		mu.Lock()
		interrupted = true
		mu.Unlock()
		var w *Watched
		if c, ok := site.(AppConn); ok {
			w, _ = c.NetConn().(*Watched)
		}
		if w != nil {
			w.interrupted.Store(true)
		}
		site.SetReadDeadline(past)
		first = <-heard
		site.SetReadDeadline(time.Time{})
		if w != nil {
			w.interrupted.Store(false)
		}
		if siteFirst {
			is = false
		}
	}
	app.SetReadDeadline(time.Time{})
	return b, first, is, said
}

// begins reports whether b can be the start of a request.
func begins(b []byte) bool {
	for _, m := range methods {
		if n := min(len(b), len(m)); string(b[:n]) == m[:n] {
			return true
		}
	}
	return false
}

// request reports whether line is the first one of a request of HTTP/1.
func request(line []byte) bool {
	f := bytes.Split(bytes.TrimSuffix(line, []byte("\r")), []byte(" "))
	return len(f) == 3 && begins(line) && len(f[1]) > 0 && (string(f[2]) == "HTTP/1.1" || string(f[2]) == "HTTP/1.0")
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

// started is sniffed for a connection without TLS.
type started struct {
	net.Conn
	first []byte
}

func (s *started) Read(p []byte) (int, error) {
	if len(s.first) == 0 {
		return s.Conn.Read(p)
	}
	n := copy(p, s.first)
	if s.first = s.first[n:]; len(s.first) == 0 {
		s.first = nil
	}
	return n, nil
}

func (s *started) CloseWrite() error {
	if c, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return s.Conn.Close()
}
