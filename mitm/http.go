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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/inspect"
)

// httpRelay relays an intercepted connection as HTTP instead of as bytes,
// so that content rules can match and edit the messages and the live
// viewer can show them. The app and the site speak the same protocol
// (the site's choice): HTTP/2 or HTTP/1.1.
//
// The messages are forwarded by net/http's reverse proxy: hop-by-hop
// headers are handled per connection, bodies are streamed and flushed as
// they arrive, trailers are kept, and an Upgrade (WebSocket over
// HTTP/1.1) is relayed as bytes after the handshake. The proxy does not
// offer WebSocket over HTTP/2, so browsers open it over HTTP/1.1.
type httpRelay struct {
	rules func() *inspect.Set // those of now, for each request
	raw   *noticing           // the connection to the site
	hub   *inspect.Hub
	app   config.App
	host  string
	proto string
	up    http.RoundTripper
	reqs  atomic.Int64
	talks func() // called for the first request
}

func (h *httpRelay) RoundTrip(req *http.Request) (*http.Response, error) {
	if h.reqs.Add(1) == 1 {
		h.talks()
	}
	x := inspect.Begin(h.rules(), h.hub, h.app, h.host, h.proto)
	if x.Request(req, h.host) {
		x.Finish(nil)
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return blockedResponse(req), nil
	}
	resp, err := h.up.RoundTrip(req)
	if err != nil {
		if errors.Is(err, inspect.ErrBlocked) {
			x.Finish(nil)
			return blockedResponse(req), nil
		}
		x.Finish(err)
		return nil, err
	}
	if h.proto == "http/1.1" && req.Method != http.MethodHead && resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 && resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body = &untilEnd{resp.Body, h.raw}
	}
	if x.Response(resp, h.host) {
		_ = resp.Body.Close()
		return blockedResponse(req), nil
	}
	return resp, nil
}

// untilEnd is the body of an answer that ends when its connection does. If
// that ended below TLS, the answer was cut off, and the app is to see that.
type untilEnd struct {
	io.ReadCloser
	raw *noticing
}

func (b *untilEnd) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF && b.raw.ended.Load() {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// blockedResponse is what the app gets for a blocked message.
func blockedResponse(req *http.Request) *http.Response {
	const body = "Blocked by a content rule of Snake on this device.\n"
	return &http.Response{StatusCode: http.StatusForbidden, Status: "403 Forbidden", Proto: req.Proto,
		ProtoMajor: req.ProtoMajor, ProtoMinor: req.ProtoMinor, Request: req, ContentLength: int64(len(body)),
		Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}},
		Body:   io.NopCloser(strings.NewReader(body))}
}

// relayHTTP serves the app's connection until it ends, closes both, and
// returns how many requests the app sent; talks is called at the first.
// began gets what ends it once the requests under way are answered.
func relayHTTP(app, site *tls.Conn, proto, host string, who config.App, rules func() *inspect.Set, hub *inspect.Hub, talks func(), began func(stop func())) int64 {
	defer app.Close()
	defer site.Close()
	h := &httpRelay{rules: rules, raw: site.NetConn().(*noticing), hub: hub, app: who, host: host, proto: proto, talks: talks}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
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
		Transport:     h,
		FlushInterval: -1, // pass on what arrives at once (streams, events)
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// The site's side failed: the app's request fails too.
			panic(http.ErrAbortHandler)
		},
		ErrorLog: quiet,
	}
	srv := &http.Server{Handler: rp, ReadHeaderTimeout: 60 * time.Second, IdleTimeout: 5 * time.Minute, ErrorLog: quiet}
	// A switched protocol (WebSocket) keeps its handler running after the
	// server let go of the connection: wait for it too.
	var handlers sync.WaitGroup
	// Once the site has ended its side, the app is told not to send more
	// here: it would fail.
	raw := h.raw
	serve := func() int64 {
		ln := &oneConnListener{conn: app, done: make(chan struct{})}
		srv.ConnState = func(c net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				ln.finish()
			}
		}
		srv.Serve(ln)
		if ln.taken() {
			<-ln.done
		}
		handlers.Wait()
		srv.Close()
		return h.reqs.Load()
	}
	if proto == "h2" {
		cc, err := (&http2.Transport{DisableCompression: true}).NewClientConn(site)
		if err != nil {
			return 0
		}
		h.up = cc
		var once sync.Once
		stop := func() { once.Do(func() { go srv.Shutdown(context.Background()) }) }
		// The site may also say that it takes no more requests (GOAWAY) and
		// end the connection later: the app hears that too.
		srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlers.Add(1)
			defer handlers.Done()
			defer func() {
				if s := cc.State(); s.Closing || s.Closed {
					stop()
				}
			}()
			rp.ServeHTTP(w, r)
		})
		raw.then(stop)
		began(stop)
		return serve()
	}
	// HTTP/1.1: one connection each way.
	var once sync.Once
	tr := &http.Transport{
		DisableCompression: true, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1,
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var c net.Conn
			once.Do(func() { c = site })
			if c == nil {
				return nil, errors.New("the connection to the site has ended")
			}
			return c, nil
		},
	}
	defer tr.CloseIdleConnections()
	h.up = tr
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		rp.ServeHTTP(w, r)
	})
	stop := func() { srv.SetKeepAlivesEnabled(false) }
	raw.then(stop)
	began(stop)
	return serve()
}

// quiet: what goes wrong in a message names the site, and is in the viewer.
var quiet = log.New(io.Discard, "", 0)

// oneConnListener hands out one connection, then waits until it is done.
type oneConnListener struct {
	conn net.Conn
	mu   sync.Mutex
	gave bool
	done chan struct{}
	fin  sync.Once
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.gave {
		l.gave = true
		l.mu.Unlock()
		return l.conn, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, net.ErrClosed
}

// taken is false when the server was stopped before it took the connection.
func (l *oneConnListener) taken() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.gave
}

func (l *oneConnListener) finish()        { l.fin.Do(func() { close(l.done) }) }
func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
