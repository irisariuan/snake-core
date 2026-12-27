package mitm

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// halfOpen is how long nothing may arrive once one side has ended.
const halfOpen = 2 * time.Minute

// Watched notices a connection that ends below TLS, without the goodbye
// that says all of it has arrived. (crypto/tls takes that for an end.)
type Watched struct {
	net.Conn
	clear bool // without TLS: an end is one
	cut   atomic.Bool
	// A Read that fails now was only interrupted; a real end comes again.
	// (Not every connection says which it was in the same way.)
	interrupted atomic.Bool

	mu   sync.Mutex
	over bool
	f    func()
}

// Watch returns c watched. Run the TLS to the site on one: without it, Relay
// and HTTP take an answer that was cut off for a whole one, and HTTP does not
// tell the app when the site ends an idle connection.
func Watch(c net.Conn) *Watched { return &Watched{Conn: c} }

// Clear returns a connection without TLS as Relay and HTTP take it. It is
// watched.
func Clear(c net.Conn) AppConn { return bare{&Watched{Conn: c, clear: true}} }

type bare struct{ *Watched }

func (c bare) NetConn() net.Conn { return c.Watched }

// CloseWrite tells the other side that nothing more comes, where the connection
// can do that.
func (c bare) CloseWrite() error {
	if w, ok := c.Watched.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

// Cut reports whether reading ended below TLS.
func (c *Watched) Cut() bool { return c.cut.Load() }

func (c *Watched) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil && !c.interrupted.Load() {
		if !c.clear || err != io.EOF {
			c.cut.Store(true)
		}
		c.end()
	}
	return n, err
}

func (c *Watched) Close() error {
	defer c.end()
	return c.Conn.Close()
}

func (c *Watched) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over = true; c.f != nil {
		go c.f()
		c.f = nil
	}
}

// Over reports whether the connection has ended, on either side.
func (c *Watched) Over() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.over
}

// Then has f called once the connection has ended, on either side.
func (c *Watched) Then(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over {
		go f()
		return
	}
	c.f = f
}

var bufs = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }} // a TLS record

// Relay copies both ways until both directions ended, or one has and
// nothing arrives for halfOpen, and closes both. It returns how much the app
// sent; talks is called when it sends for the first time, and may be nil.
// left: the app ended the connection, not the site.
func Relay(app, site AppConn, talks func()) (sent int64, left bool) {
	defer site.Close()
	defer app.Close()
	var last atomic.Int64 // since base, when something last arrived
	base := time.Now()
	type end struct {
		fromApp bool
		n       int64
		clean   bool
	}
	ends := make(chan end, 2)
	var first atomic.Int32 // who ended it: 1 the app, 2 the site
	ended := func(byApp bool) {
		who := int32(2)
		if byApp {
			who = 1
		}
		first.CompareAndSwap(0, who)
	}
	pipe := func(dst, src AppConn, fromApp bool) {
		bp := bufs.Get().(*[]byte)
		defer bufs.Put(bp)
		e := end{fromApp: fromApp}
		for {
			n, err := src.Read(*bp)
			if n > 0 {
				last.Store(int64(time.Since(base)))
				if fromApp && e.n == 0 && talks != nil {
					talks()
				}
				e.n += int64(n)
				if _, werr := dst.Write((*bp)[:n]); werr != nil {
					ended(!fromApp)
					break
				}
			}
			if err != nil {
				ended(fromApp) // before the other side hears of it
				e.clean = err == io.EOF
				if c, ok := src.NetConn().(*Watched); ok && c.Cut() {
					e.clean = false
				}
				break
			}
		}
		if e.clean {
			dst.CloseWrite()
		}
		ends <- e
	}
	go pipe(site, app, true)
	go pipe(app, site, false)
	e := <-ends
	left = first.Load() == 1
	add := func(e end) {
		if e.fromApp {
			sent = e.n
		}
	}
	add(e)
	if e.clean {
		t := time.NewTicker(halfOpen / 4)
		defer t.Stop()
		began := time.Since(base)
		for {
			select {
			case e = <-ends:
				add(e)
				return sent, left
			case <-t.C:
			}
			if quiet := time.Since(base) - max(began, time.Duration(last.Load())); quiet > halfOpen {
				break
			}
		}
	}
	if !e.clean && !e.fromApp {
		app.NetConn().Close() // cut off, as the site's side was: the app is to notice
	}
	app.Close()
	site.Close()
	add(<-ends)
	return sent, left
}
