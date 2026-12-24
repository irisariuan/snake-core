package mitm

import (
	"bytes"
	"crypto/tls"
	"net"
	"sync"
	"time"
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

	var b []byte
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
		end := bytes.IndexByte(piece[:n], '\n')
		if end >= 0 {
			end += len(b)
		}
		b = append(b, piece[:n]...)
		if end >= 0 {
			isHTTP = request(b[:end])
			break
		}
		// After a read that was interrupted the next one goes on as if
		// nothing was; any other error comes again.
		if err != nil || !begins(b) {
			break
		}
	}

	a = app
	if len(b) > 0 {
		a = &sniffed{app, b}
	}
	if site != nil {
		mu.Lock()
		interrupted = true
		mu.Unlock()
		w, watched := site.NetConn().(*Watched)
		if watched {
			w.interrupted.Store(true)
		}
		site.SetReadDeadline(past)
		first := <-heard
		site.SetReadDeadline(time.Time{})
		if watched {
			w.interrupted.Store(false)
		}
		s = site
		if len(first) > 0 {
			s = &sniffed{site, first}
		}
		if siteFirst {
			isHTTP = false
		}
	}
	app.SetReadDeadline(time.Time{})
	return a, s, isHTTP, said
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
