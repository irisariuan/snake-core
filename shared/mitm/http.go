package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/irisariuan/snake-core/shared/content"
)

// HTTP relays an intercepted connection as HTTP instead of as bytes,
// so that content rules can match and edit the messages and the live
// viewer can show them. The app and the site speak the same protocol
// (the site's choice): HTTP/2 or HTTP/1.1.
//
// The messages are forwarded by net/http's reverse proxy: hop-by-hop
// headers are handled per connection, bodies are streamed and flushed as
// they arrive, trailers are kept, and an Upgrade (WebSocket over
// HTTP/1.1) is relayed as what the Exchange makes of the answer's body. The proxy does not
// offer WebSocket over HTTP/2, so browsers open it over HTTP/1.1.
type HTTP struct {
	// Site is nil or has its TLS, which is to run on a Watched, see Watch. Without one (nil) only
	// what an Exchange answers itself is answered; any other request gets
	// the text NoSite, and the app is to connect again.
	App    AppConn
	Site   AppConn
	NoSite string
	// Plain: neither side has TLS (App and Site are of Clear), and Proto is
	// "http/1.1". Requests that are for another name than Host are none of the
	// Exchange's.
	Plain bool
	// Lists reports, with Plain, whether requests for another name are to go
	// through rules too: they are sent back, for a connection of their own. It
	// may be nil.
	Lists func(name string) bool
	Proto string // "h2" or "http/1.1"
	// Window bounds what waits here of messages that the other side does not
	// take, with HTTP/2.
	Window Window
	Host   string
	// As is the name or address the site was asked for and proved to be,
	// when that is not Host (see as.go); "": Host.
	As string
	// Exchange begins one request and its answer.
	Exchange func() Exchange
	// NoTLS reports whether the app is known not to get far at Host with TLS:
	// it is left alone with addresses of As that begin with https://. nil: it is not.
	NoTLS   func() bool
	Blocked string // the text the app gets for a blocked message
	Talks   func() // called for the first request; may be nil
	// Began gets what ends the connection once the requests under way are
	// answered, and a WebSocket at once; may be nil.
	Began func(stop func())
	// Reopen opens another connection to the site, the same way as Site and
	// with Proto, for a request that was held (Holder) until Site had ended.
	// nil: such a request fails.
	Reopen func(ctx context.Context) (AppConn, error)
	// Elsewhere opens a connection to another site, for requests that an
	// Exchange leads there (Mover), offering these protocols (ALPN). nil: such
	// a request fails.
	Elsewhere func(ctx context.Context, name string, alpn []string) (*tls.Conn, error)

	// Switched is told that the connection was given to another protocol
	// (WebSocket) at such a site; may be nil.
	Switched func(to string)

	others others
	aside  atomic.Bool // a request was answered without Site
	began  time.Time
	raw    *Watched
	gone   func() bool // Site takes no more requests, or that is not known
	// letGo has the app open another connection for its next request, once
	// Site is gone.
	letGo func()
	up    http.RoundTripper
	reqs  atomic.Int64
	used  atomic.Bool // something was sent on Site
	// The connection was given to another protocol (WebSocket), and it is to
	// end: whichever comes second ends it.
	switched, leave atomic.Bool
	last            Exchange  // the one that switched it
	switchedTo      io.Closer // the site's side then
}

// Exchange applies the rules to one request and its answer.
type Exchange interface {
	// Request and Response may change what they get and wrap its body.
	// blocked: it is not to be passed on.
	Request(req *http.Request, host string) (blocked bool)
	Response(resp *http.Response, host string) (blocked bool)
	// Finish ends the exchange. It may be called again.
	Finish(err error)
}

// Holder is an Exchange that may have a request wait before it is sent, and
// change it.
type Holder interface {
	// Hold comes after Request. stop: the request is not to be sent. waited:
	// it waited for some time.
	Hold(req *http.Request, host string) (stop, waited bool, err error)
}

// Faker is an Exchange that may answer a request itself, after Request (and
// Hold) let it through; nil: it does not. The answer goes through Response too.
type Faker interface {
	Fake(req *http.Request, host string) (*http.Response, error)
}

// Mover is an Exchange that may lead a request to another site: a name or an
// address, asked for after Fake. "": it stays with this one.
type Mover interface{ Elsewhere() string }

// hold has the request wait if x wants that.
func (h relayed) hold(x Exchange, req *http.Request) (stop, waited bool, err error) {
	y, ok := x.(Holder)
	if !ok {
		return false, false, nil
	}
	if stop, waited, err = y.Hold(req, h.Host); stop && h.gone() {
		h.letGo()
	}
	return stop, waited, err
}

// sender is what is to send a request, which may have waited until Site had
// ended.
func (h relayed) sender(ctx context.Context, waited bool) (http.RoundTripper, error) {
	if !waited || h.Reopen == nil || !h.gone() {
		return h.up, nil
	}
	site, err := h.Reopen(ctx)
	if err != nil {
		return nil, err
	}
	h.letGo()
	return Once(site, h.Window), nil
}

// relayed is HTTP as a RoundTripper.
type relayed struct{ *HTTP }

func (h relayed) RoundTrip(req *http.Request) (*http.Response, error) {
	if h.reqs.Add(1) == 1 && h.Talks != nil {
		h.Talks()
	}
	if in, ok := req.Context().Value(inbound{}).(serverSide); ok && req.Body != nil && h.Proto == "h2" {
		req.Body = &upload{req.Body, in.body}
	}
	if req.Body != nil && req.Body != http.NoBody && h.Proto == "http/1.1" {
		req.Body = &toEnd{ReadCloser: req.Body} // below what the rules put around it
	}
	if h.Plain && !h.own(req) {
		return h.stranger(req)
	}
	x := h.Exchange()
	if x.Request(req, h.Host) {
		if req.Body != nil {
			drop(req)
		}
		x.Finish(nil)
		return h.blocked(req), nil
	}
	stop, waited, err := h.hold(x, req)
	if stop {
		if req.Body != nil {
			drop(req)
		}
		x.Finish(nil)
		return h.blocked(req), nil
	}
	var resp *http.Response
	if f, ok := x.(Faker); ok && err == nil {
		resp, err = f.Fake(req, h.Host)
	}
	if resp != nil && err == nil {
		h.aside.Store(true)
		if waited && h.gone() {
			h.letGo()
		}
		if x.Response(resp, h.Host) {
			return h.blocked(req), nil
		}
		return resp, nil
	}
	to := ""
	if y, ok := x.(Mover); ok {
		to = y.Elsewhere()
	}
	var up http.RoundTripper
	if err == nil && to == "" {
		if h.Proto == "http/1.1" && !h.used.Load() && h.aside.Load() && time.Since(h.began) > UnusedFor {
			waited = true // nobody noticed if the site ended it meanwhile
		}
		up, err = h.sender(req.Context(), waited)
	}
	if err == nil && to != "" {
		if waited && h.gone() {
			h.letGo()
		}
		h.aside.Store(true)
		resp, err = h.elsewhere(req, to)
	} else if err == nil {
		if _, other := up.(*once); !other {
			h.used.Store(true)
		}
		resp, err = up.RoundTrip(h.asked(req))
	} else if req.Body != nil {
		_ = req.Body.Close()
	}
	if err != nil {
		if errors.Is(err, content.ErrBlocked) {
			x.Finish(nil)
			return h.blocked(req), nil
		}
		x.Finish(err)
		return nil, err
	}
	if to == "" {
		h.told(resp, req)
	}
	if _, once := up.(*once); to == "" && !once && h.Proto == "http/1.1" && req.Method != http.MethodHead && resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 && resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body = &untilEnd{resp.Body, h.raw}
	}
	if x.Response(resp, h.Host) {
		if t, ok := resp.Body.(taker); ok {
			late := time.AfterFunc(takeFor, func() { _ = resp.Body.Close() })
			t.Take()
			late.Stop()
		}
		_ = resp.Body.Close()
		return h.blocked(req), nil
	}
	if resp.StatusCode == http.StatusSwitchingProtocols && h.Proto != "h2" {
		h.last, h.switchedTo = x, h.Site
		if _, once := up.(*once); to != "" || once {
			h.switchedTo = resp.Body
		}
		if h.switched.Store(true); h.leave.Load() {
			_ = resp.Body.Close()
		}
		if to != "" && h.Switched != nil {
			h.Switched(to)
		}
	}
	return resp, nil
}

// own reports whether a request is for Host. Over TLS the app said so with
// the name.
func (h relayed) own(req *http.Request) bool {
	host := hostName(req.Host)
	return host == "" || sameHost(host, h.Host)
}

// hostName is a Host header without its port.
func hostName(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		return hostText(name)
	}
	return host
}

// stranger sends on a request for another site than the first one on the
// connection, as programs send them that take the server for a proxy. A
// server that a redirect: rule leads Host to does not have it.
func (h relayed) stranger(req *http.Request) (*http.Response, error) {
	if h.As == "" && (h.Lists == nil || !h.Lists(hostName(req.Host))) {
		h.used.Store(true)
		return h.up.RoundTrip(req)
	}
	if req.Body != nil {
		_ = req.Body.Close()
	}
	h.letGo()
	return says(req, http.StatusMisdirectedRequest, "This connection is for another site.\n"), nil
}

// hangUp ends the connection if it was switched to another protocol: there
// is no answer after which that would be over.
func (h *HTTP) hangUp() {
	if h.leave.Store(true); h.switched.Load() {
		go h.switchedTo.Close() // may wait for the site
	}
}

// taker is the body of a blocked message whose start the viewer is to show.
type taker interface{ Take() }

// UnusedFor is how long a connection to the site on which nothing was sent is
// taken to be still open. Only tests change it.
var UnusedFor = 5 * time.Second

// takeFor is how long that start may take to come: the app waits for its
// answer meanwhile.
const takeFor = 2 * time.Second

// inbound is the key of the server's side of a request.
type inbound struct{}

// serverSide is what the server has of a request. The reverse proxy hands on
// another body, whose Close does nothing (in Go 1.26).
type serverSide struct {
	w    http.ResponseWriter
	body io.Closer
}

// upload is the body of an HTTP/2 request. A site may answer before it has
// all of it, and the app then stops sending (Go's client does for a redirect)
// and waits for the end of the answer. That comes only once nobody reads the
// upload any more, so Close has to end a Read. With HTTP/2 it never waits.
type upload struct {
	io.ReadCloser
	server io.Closer
}

func (u *upload) Close() error {
	err := u.ReadCloser.Close()
	_ = u.server.Close()
	return err
}

// toEnd is a body that is not read any more after its end. The transport
// looks once more whether something follows, and if the site has answered by
// then, the server's body is closed: the transport takes that for a failed
// upload and ends the connection to the site, and the app's ends with it, just
// when it may send its next request.
type toEnd struct {
	io.ReadCloser
	ended atomic.Bool
}

func (b *toEnd) Read(p []byte) (int, error) {
	if b.ended.Load() {
		return 0, io.EOF
	}
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.ended.Store(true)
	}
	return n, err
}

// drop ends a blocked upload, of which the viewer may get the start. The
// server's body cannot be closed while it is read, and closing it also waits
// for some of the rest: only a deadline ends that when the app stalls.
func drop(req *http.Request) {
	in, ok := req.Context().Value(inbound{}).(serverSide)
	c := http.NewResponseController(in.w)
	ok = ok && c.SetReadDeadline(time.Now().Add(takeFor)) == nil
	if t, is := req.Body.(taker); is && ok {
		t.Take()
	} else if ok && req.ProtoMajor == 1 && req.Header.Get("Expect") != "" {
		// The app may wait for a "100 Continue", which closing does not send.
		_ = c.SetReadDeadline(time.Unix(1, 0))
	}
	_ = req.Body.Close()
	if !ok {
		return
	}
	_ = in.body.Close() // while the deadline holds: else the server waits for the rest
	_ = c.SetReadDeadline(time.Time{})
	if req.ProtoMajor == 1 && req.Context().Err() != nil {
		// A read that failed ended the context of the whole connection, and
		// with it all later requests on it.
		in.w.Header().Set("Connection", "close")
	}
}

// forward hands a request to the reverse proxy.
func forward(rp http.Handler, w http.ResponseWriter, r *http.Request) {
	rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), inbound{}, serverSide{w, r.Body})))
}

// untilEnd is the body of an answer that ends when its connection does. If
// that ended below TLS, the answer was cut off, and the app is to see that.
type untilEnd struct {
	io.ReadCloser
	raw *Watched
}

func (b *untilEnd) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF && b.raw.Cut() {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// blocked is what the app gets for a blocked message.
func (h *HTTP) blocked(req *http.Request) *http.Response {
	return says(req, http.StatusForbidden, h.Blocked)
}

func says(req *http.Request, status int, text string) *http.Response {
	return &http.Response{StatusCode: status, Status: strconv.Itoa(status) + " " + http.StatusText(status), Proto: req.Proto,
		ProtoMajor: req.ProtoMajor, ProtoMinor: req.ProtoMinor, Request: req, ContentLength: int64(len(text)),
		Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}},
		Body:   io.NopCloser(strings.NewReader(text))}
}

// noSite answers for a site that there is no connection to.
type noSite struct {
	text string
	stop func()
}

func (n noSite) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	n.stop() // the next connection tries the site again
	return says(req, http.StatusBadGateway, n.text), nil
}

// Relay serves the app's connection until it ends, closes both, and returns
// how many requests the app sent. left: the app ended it, not the site nor
// Began's stop.
func (h *HTTP) Relay() (sent int64, left bool) {
	app, site, host := h.App, h.Site, h.Host
	h.began = time.Now()
	defer app.Close()
	defer h.others.close()
	if site == nil {
		h.raw = Watch(app) // never read
	} else {
		defer site.Close()
		var ok bool
		if h.raw, ok = site.NetConn().(*Watched); !ok {
			h.raw = Watch(site) // never read: such a connection is never cut off
		}
	}
	began := h.Began
	if began == nil {
		began = func(func()) {}
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			if pr.Out.URL.Scheme = "https"; h.Plain {
				pr.Out.URL.Scheme = "http"
			}
			pr.Out.URL.Host = host
			pr.Out.Host = pr.In.Host
			// As the app sent them: the reverse proxy leaves these out, and
			// what does not parse in the query.
			for _, k := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v, ok := pr.In.Header[k]; ok {
					pr.Out.Header[k] = v
				}
			}
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
		},
		Transport:     relayed{h},
		FlushInterval: -1, // pass on what arrives at once (streams, events)
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// The site's side failed: the app's request fails too.
			panic(http.ErrAbortHandler)
		},
		ErrorLog: quiet,
	}
	srv := &http.Server{Handler: rp, ReadHeaderTimeout: 60 * time.Second, IdleTimeout: 5 * time.Minute, ErrorLog: quiet, HTTP2: h.Window.config()}
	// A switched protocol (WebSocket) keeps its handler running after the
	// server let go of the connection: wait for it too.
	var handlers sync.WaitGroup
	// Once the site has ended its side, the app is told not to send more
	// here: it would fail.
	raw := h.raw
	var stopped atomic.Bool
	serve := func() (int64, bool) {
		ln := &oneConnListener{conn: app, done: make(chan struct{}), closed: make(chan struct{})}
		srv.ConnState = func(c net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				ln.finish()
			}
		}
		srv.Serve(ln)
		if ln.taken() {
			<-ln.done
		}
		left := !stopped.Load()
		handlers.Wait()
		srv.Close()
		if h.last != nil {
			h.last.Finish(nil) // the reverse proxy may have refused the answer
		}
		return h.reqs.Load(), left
	}
	if h.Proto == "h2" {
		var cc *http2.ClientConn
		if site != nil {
			var err error
			if cc, err = h.Window.client(site); err != nil {
				return 0, false
			}
			h.up = cc
		}
		// Without a site nothing is ever sent on a connection of its own.
		h.gone = func() bool {
			if cc == nil {
				return false
			}
			s := cc.State()
			return s.Closed || s.Closing
		}
		h.letGo = func() {}
		var once sync.Once
		stop := func() {
			once.Do(func() {
				stopped.Store(true)
				// Shutdown tells the connections it knows, and the app's may
				// only be on its way in: so again until all is over.
				go func() {
					for wait := 100 * time.Millisecond; ; wait *= 2 {
						ctx, cancel := context.WithTimeout(context.Background(), wait)
						err := srv.Shutdown(ctx)
						cancel()
						if err == nil {
							return
						}
					}
				}()
			})
		}
		if site == nil {
			h.up = noSite{h.NoSite, stop}
		}
		// The site may also say that it takes no more requests (GOAWAY) and
		// end the connection later: the app hears that too.
		srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlers.Add(1)
			defer handlers.Done()
			defer func() {
				if cc == nil {
					return
				}
				if s := cc.State(); s.Closing || s.Closed {
					stop()
				}
			}()
			forward(rp, w, r)
		})
		raw.Then(stop)
		began(stop)
		return serve()
	}
	// HTTP/1.1: one connection each way.
	var once sync.Once
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var c net.Conn
		once.Do(func() { c = site })
		if c == nil {
			return nil, errors.New("the connection to the site has ended")
		}
		return c, nil
	}
	tr := &http.Transport{
		DisableCompression: true, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1,
		TLSNextProto:   map[string]func(string, *tls.Conn) http.RoundTripper{},
		DialContext:    dial,
		DialTLSContext: dial,
	}
	defer tr.CloseIdleConnections()
	h.up = tr
	h.gone = func() bool { return !h.used.Load() || raw.Over() } // nobody reads it before the first request
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		forward(rp, w, r)
	})
	stop := func() {
		stopped.Store(true)
		srv.SetKeepAlivesEnabled(false)
	}
	h.letGo = func() {
		stop()
		if site != nil {
			_ = site.Close()
		}
	}
	if site == nil {
		h.up = noSite{h.NoSite, stop}
		h.gone = func() bool { return false }
	}
	raw.Then(stop)
	began(func() {
		stop()
		h.hangUp()
	})
	return serve()
}

// quiet: what goes wrong in a message names the site, and is in the viewer.
var quiet = log.New(io.Discard, "", 0)

// oneConnListener hands out one connection, then waits until it is done.
type oneConnListener struct {
	conn net.Conn
	mu   sync.Mutex
	gave bool
	done chan struct{} // the connection has ended
	fin  sync.Once

	closed chan struct{} // the server is to end
	shut   sync.Once
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.gave {
		l.gave = true
		l.mu.Unlock()
		return l.conn, nil
	}
	l.mu.Unlock()
	select {
	case <-l.done:
	case <-l.closed:
	}
	return nil, net.ErrClosed
}

// taken is false when the server was stopped before it took the connection.
func (l *oneConnListener) taken() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.gave
}

func (l *oneConnListener) finish()        { l.fin.Do(func() { close(l.done) }) }
func (l *oneConnListener) Close() error   { l.shut.Do(func() { close(l.closed) }); return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
