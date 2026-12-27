package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"
)

// Requests that a rule leads to another site (Mover) go on connections of
// their own, which only this connection of the app uses.

const (
	// othersFor is how long new requests go on the same connections: the
	// policies may let none go there any more, or another way.
	othersFor = time.Minute
	othersMax = 16 // to one site at once
)

var errNoElsewhere = errors.New("a request cannot go to another site from here")

// others are the connections to other sites.
type others struct {
	mu    sync.Mutex
	since time.Time
	up    *http.Transport // speaks what the site chooses
	http1 *http.Transport // for a switch of protocols (WebSocket)
	// first has the first connection to a site by up made alone: it tells
	// whether one is enough. Closed: it is there.
	first map[string]chan struct{}
}

// turn waits until a request to the site to may go, no longer than ctx. The
// caller calls done, which may be called again, once it has a connection or has
// failed.
func (o *others) turn(ctx context.Context, to string) (done func()) {
	o.mu.Lock()
	c := o.first[to]
	if c == nil {
		c = make(chan struct{})
		o.first[to] = c
		o.mu.Unlock()
		return sync.OnceFunc(func() { close(c) })
	}
	o.mu.Unlock()
	select {
	case <-c:
	case <-ctx.Done():
	}
	return func() {}
}

// get is what sends a request.
func (o *others) get(h *HTTP, switches bool) *http.Transport {
	o.mu.Lock()
	defer o.mu.Unlock()
	if now := time.Now(); o.up == nil || now.Sub(o.since) > othersFor {
		o.closeLocked()
		o.first = map[string]chan struct{}{}
		o.since, o.up, o.http1 = now, h.toOthers("h2", "http/1.1"), h.toOthers("http/1.1")
	}
	if switches {
		return o.http1
	}
	return o.up
}

// close ends the connections that no request is on; the others end with it.
func (o *others) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closeLocked()
}

func (o *others) closeLocked() {
	if o.up != nil {
		o.up.CloseIdleConnections()
		o.http1.CloseIdleConnections()
	}
}

func (h *HTTP) toOthers(alpn ...string) *http.Transport {
	t := &http.Transport{DisableCompression: true, ForceAttemptHTTP2: len(alpn) > 1, MaxConnsPerHost: othersMax, MaxIdleConnsPerHost: othersMax, IdleConnTimeout: othersFor, HTTP2: h.Window.config(),
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			name, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return h.Elsewhere(ctx, name, alpn)
		}}
	if len(alpn) == 1 {
		t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return t
}

// alone is a context without values: those of the reverse proxy would pass a
// site's early answers (1xx) on past the rules.
type alone struct{ context.Context }

func (alone) Value(any) any { return nil }

// elsewhere sends a request to the site to. Its headers are ready.
func (h relayed) elsewhere(req *http.Request, to string) (*http.Response, error) {
	if h.Elsewhere == nil && h.Site == nil {
		return h.up.RoundTrip(req) // says so, and the next connection has a way
	}
	if h.Elsewhere == nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errNoElsewhere
	}
	switches := req.Header.Get("Upgrade") != ""
	up, done := h.others.get(h.HTTP, switches), func() {}
	if !switches {
		done = h.others.turn(req.Context(), to)
	}
	defer done()
	var mu sync.Mutex
	var raw *Watched // of the connection that the request went on
	ctx := httptrace.WithClientTrace(alone{req.Context()}, &httptrace.ClientTrace{GotConn: func(c httptrace.GotConnInfo) {
		done()
		mu.Lock()
		defer mu.Unlock()
		raw = nil
		if t, ok := c.Conn.(*tls.Conn); ok {
			raw, _ = t.NetConn().(*Watched)
		}
	}})
	out := req.WithContext(ctx)
	u := *req.URL
	u.Scheme, u.Host = "https", hostText(to)
	out.URL, out.Host = &u, u.Host
	resp, err := up.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	mu.Lock()
	defer mu.Unlock()
	if raw != nil && resp.ProtoMajor == 1 && req.Method != http.MethodHead && resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 && resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body = &untilEnd{resp.Body, raw}
	}
	return resp, nil
}
