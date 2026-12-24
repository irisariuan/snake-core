package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/mitm"
	"github.com/irisariuan/snake-core/shared/sni"
)

// HTTPS interception (config.MITM, package mitm): after a connection was
// decided and opened, as without it, its first bytes tell the site, and
// mitm.Proxy may take it over. Snake's own connection to the site is the
// one the policies chose, and so are those that replace it.

// SetMITM gives the engine what intercepts HTTPS. It is called before the
// engine is used.
func (e *Engine) SetMITM(m *mitm.Proxy) { e.mitm = m }

// opener is the policy whose lines interception goes by: the one that takes
// the connection, else the one for what none takes (0: none).
func (e *Engine) opener(v decide.Verdict) int {
	if v.Policy != 0 {
		return v.Policy
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dec.Rest(e.at)
}

// intercepts reports whether a connection is to be read for interception:
// one of this device's own programs, not of a device it serves, which has
// not been given the certificate. A pause pauses this too.
func (e *Engine) intercepts(app config.App, policy int, dst netip.AddrPort) bool {
	if e.mitm == nil || dst.Port() != 443 || app.Device != "" || !e.mitm.On(policy) {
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
// what it returns is to be joined. f and r are how it was opened.
func (e *Engine) intercept(f decide.Flow, r route, known []string, dst netip.AddrPort, in, out net.Conn, seq uint64, redial func(context.Context) (net.Conn, error)) (_, _ net.Conn, done bool) {
	app, policy := f.App, e.opener(r.v)
	h, whole, in := sni.TCPHello(in)
	if !whole || e.hidesName(h, known, dst) || !e.mitm.Wants(app, policy, h.ServerName) {
		return in, out, false
	}
	req := mitm.Request{App: app, Policy: policy, Conn: seq, Name: h.ServerName, ALPN: h.ALPN, Client: in, Up: out, Redial: redial,
		Ask: e.askFor(app, h.ServerName), Began: func() { e.change(seq, func(r *Record) { r.Intercepted, r.Conn = true, seq }) }}
	if r.v.Redirect != "" {
		req.To, req.AskTo = e.ledSite(f, r.v, h.ServerName)
	}
	up, done, err := e.mitm.Intercept(req)
	if err != nil {
		e.change(seq, func(r *Record) { r.Error = err.Error() }) // before the program sees the end
		in.Close()
		return nil, nil, true
	}
	return in, up, done
}

// ledSite is where the redirect: rule that v names leads the site that a
// connection says it is for, and how to ask about it: as the rule's policy
// asks. "": the rule is not about that site, but about another one at the
// address, which would be taken for it.
func (e *Engine) ledSite(f decide.Flow, v decide.Verdict, name string) (string, mitm.Ask) {
	f.Names = []string{name}
	if now := e.planOr(f, false).v; now.Policy != v.Policy || now.Redirect != v.Redirect {
		return "", nil
	}
	server := e.resolverFor(f)
	return v.Redirect, func(ctx context.Context, network string, q []byte) []byte {
		resp, _ := e.answerIn(ctx, time.Now(), f.App, server, network, q, &ledFlow{f, v.Redirect}, 2)
		return resp
	}
}

// refusesQUIC reports whether a flow is QUIC to a site that is intercepted:
// left without an answer, the program takes TCP. It returns the flow with
// nothing of it missing.
func (e *Engine) refusesQUIC(app config.App, policy int, known []string, dst netip.AddrPort, in net.Conn) (net.Conn, bool) {
	buf := udpBufPool.Get().(*[]byte)
	h, begins, in := sni.UDPHello(in, *buf)
	udpBufPool.Put(buf)
	if h.ServerName == "" && len(known) > 0 {
		h.ServerName = known[0] // the part that says it did not arrive
	}
	if !begins || e.hidesName(h, known, dst) {
		return in, false
	}
	return in, e.mitm.DropsQUIC(context.Background(), app, policy, h.ServerName, e.askFor(app, h.ServerName))
}

// discard throws away what a refused flow still sends, until it is silent.
// Ended at once, its next datagram would begin a new flow, and one that
// says no name (a hello takes several datagrams) would get through.
func (e *Engine) discard(in net.Conn) {
	b := make([]byte, 64) // the rest of each datagram is thrown away too
	for {
		in.SetReadDeadline(time.Now().Add(e.UDPIdle))
		if _, err := in.Read(b); err != nil && !errors.Is(err, io.ErrShortBuffer) {
			return
		}
	}
}

// askFor asks what the proxy wants to know of a site as app would: the
// lookup goes the way the policies say, to a resolver that knows of the
// site already: the one its name was looked up at, else the system's.
// nil: none is known.
func (e *Engine) askFor(app config.App, name string) mitm.Ask {
	server, ok := e.names.resolverOf(name)
	if !ok && e.real != nil {
		if all := e.real(); len(all) > 0 {
			server = netip.AddrPortFrom(all[0].Unmap(), 53)
		}
	}
	if !server.IsValid() {
		return nil
	}
	return func(ctx context.Context, network string, q []byte) []byte {
		resp, _ := e.answer(ctx, app, server, network, q)
		return resp
	}
}
