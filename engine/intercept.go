package engine

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/mitm"
	"github.com/irisariuan/snake-core/sni"
)

// HTTPS interception (config.MITM, package mitm): after a connection was
// decided and opened, as without it, its first bytes tell the site, and
// mitm.Proxy may take it over. Snake's own connection to the site is the
// one the policies chose, and so are those that replace it.

// SetMITM gives the engine what intercepts HTTPS. It is called before the
// engine is used.
func (e *Engine) SetMITM(m *mitm.Proxy) { e.mitm = m }

// intercepts reports whether a connection is to be read for interception:
// one of this device's own programs, not of a device it serves, which has
// not been given the certificate. A pause pauses this too.
func (e *Engine) intercepts(app config.App, dst netip.AddrPort) bool {
	if e.mitm == nil || dst.Port() != 443 || app.Device != "" || !e.mitm.On() {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return !e.pause.Active(time.Now())
}

// hidesName reports whether the name in a ClientHello stands for another
// one, which is hidden (ECH). Browsers send a made-up ECH extension to every
// site that does not offer ECH (RFC 9849, 6.2), and only the site can tell
// the two apart. But the name of a real one, that of the company that
// carries the site, is not one the program looked up.
func (e *Engine) hidesName(h sni.Hello, known []string, dst netip.AddrPort) bool {
	return h.ECH && !(len(known) > 0 && known[0] == h.ServerName) && !e.names.asked(dst.Addr(), h.ServerName)
}

// intercept offers a connection to the proxy. done: it is over. Otherwise
// what it returns is to be joined.
func (e *Engine) intercept(app config.App, known []string, dst netip.AddrPort, in, out net.Conn, seq uint64, redial func(context.Context) (net.Conn, error)) (_, _ net.Conn, done bool) {
	h, whole, in := sni.TCPHello(in)
	if !whole || e.hidesName(h, known, dst) || !e.mitm.Wants(app, h.ServerName) {
		return in, out, false
	}
	up, done, err := e.mitm.Intercept(mitm.Request{App: app, Name: h.ServerName, ALPN: h.ALPN, Client: in, Up: out, Redial: redial,
		Ask: e.askFor(app), Began: func() { e.change(seq, func(r *Record) { r.Intercepted = true }) }})
	if err != nil {
		in.Close()
		e.change(seq, func(r *Record) { r.Error = err.Error() })
		return nil, nil, true
	}
	return in, up, done
}

// refusesQUIC reports whether a flow is QUIC to a site that is intercepted:
// left without an answer, the program takes TCP. It returns the flow with
// nothing of it missing.
func (e *Engine) refusesQUIC(app config.App, known []string, dst netip.AddrPort, in net.Conn) (net.Conn, bool) {
	buf := udpBufPool.Get().(*[]byte)
	h, begins, in := sni.UDPHello(in, *buf)
	udpBufPool.Put(buf)
	if !begins || h.ServerName == "" || e.hidesName(h, known, dst) {
		return in, false
	}
	return in, e.mitm.DropsQUIC(context.Background(), app, h.ServerName, e.askFor(app))
}

// noteAsked remembers the resolver a program of this device asks.
func (e *Engine) noteAsked(app config.App, server netip.AddrPort) {
	if app.Device == "" && e.asked.Load() != server {
		e.asked.Store(server)
	}
}

// askFor asks what the proxy wants to know of a site as app would: the
// lookup goes the way the policies say, at the resolver the programs use.
// nil: none is known.
func (e *Engine) askFor(app config.App) mitm.Ask {
	server, _ := e.asked.Load().(netip.AddrPort)
	if !server.IsValid() {
		return nil
	}
	return func(ctx context.Context, network string, q []byte) []byte {
		resp, _ := e.answer(ctx, app, server, network, q)
		return resp
	}
}
