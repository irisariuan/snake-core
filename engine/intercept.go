package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
	sniff "github.com/irisariuan/snake-core/shared/mitm"
	"github.com/irisariuan/snake-core/shared/sni"
	hiss "github.com/irisariuan/snake-hiss"
)

// HTTPS interception (config.MITM, package shared/intercept): after a connection was
// decided and opened, as without it, its first bytes tell the site, and
// mitm.Proxy may take it over. Snake's own connection to the site is the
// one the policies chose, and so are those that replace it.

// SetMITM gives the engine what intercepts HTTPS. It is called before the
// engine is used.
func (e *Engine) SetMITM(m *mitm.Proxy) {
	if e.mitm = m; m == nil {
		return
	}
	m.Sessions = e.sessions
	m.Network = func(name string) (hiss.Value, bool) {
		e.mu.RLock()
		dec, at, looking := e.dec, e.at, e.unplaced()
		e.mu.RUnlock()
		return dec.OnNetwork(at, looking, name)
	}
}

// opener is the policy whose lines interception goes by: the one that takes
// the connection, else the one for what none takes (0: none). It is
// config.Led of it for one that a rule leads to another name. (At an address the
// server is asked for the old name, and needs no other certificate.)
func (e *Engine) opener(v decide.Verdict) int {
	if v.Policy != 0 && v.Redirect != "" && slices.ContainsFunc(append([]string{v.Redirect}, v.Else...), isName) {
		return config.Led(v.Policy) // whichever of them it is led to
	}
	if v.Policy != 0 {
		return v.Policy
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dec.Rest(e.at)
}

// isName says whether a redirect to to leads to a name, and not to an address.
func isName(to string) bool {
	_, err := netip.ParseAddr(to)
	return err != nil
}

// openerOf is opener for a site whose name was found out after the way of its
// connection was chosen.
func (e *Engine) openerOf(app config.App, dst netip.AddrPort, name string) int {
	return e.opener(e.planOr(decide.Flow{App: app, Names: e.namedBy(app, name), Dst: dst.Addr(), Network: "tcp", Port: dst.Port()}, false).v)
}

// intercepts reports whether a connection is to be read for interception:
// one of this device's own programs, not of a device it serves, which has
// not been given the certificate. A pause pauses this too.
func (e *Engine) intercepts(app config.App, policy int, dst netip.AddrPort) bool {
	return dst.Port() == 443 && e.mitm != nil && (e.mitm.On(policy) || e.mitm.Owes() || e.opensHidden(app)) && e.reads(app)
}

// opensHidden reports whether the app's connections are to be read whatever
// policy takes them: that was found without the names that the app hides.
func (e *Engine) opensHidden(app config.App) bool {
	if !e.mitm.OpensHidden(app) {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dec.AnyOpener(app, e.at, func(policy int) bool { return e.mitm.On(policy) || e.mitm.On(config.Led(policy)) })
}

// reads is the part of intercepts that no site has to be known for.
func (e *Engine) reads(app config.App) bool {
	if e.mitm == nil || app.Device != "" {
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
// carries the site, is not one the program looked up. One whose keys were
// taken out of the answer is said for itself, whatever its address.
func (e *Engine) hidesName(app config.App, h sni.Hello, known []string, dst netip.AddrPort) bool {
	return h.ECH && !(len(known) > 0 && known[0] == h.ServerName) && !e.names.asked(dst.Addr(), h.ServerName) && !e.mitm.Bare(app, h.ServerName)
}

// intercept offers a connection to the proxy. done: it is over. Otherwise
// what it returns is to be joined. f and r are how it was opened, known the
// names from before it said one itself, ours whether Snake has ended it.
func (e *Engine) intercept(f decide.Flow, r route, known []string, dst netip.AddrPort, in, out net.Conn, seq uint64, ours func() bool, redial func(context.Context) (net.Conn, error)) (_, _ net.Conn, done bool) {
	app, policy := f.App, e.opener(r.v)
	h, whole, in := sni.TCPHello(in)
	ended := e.mitm.Ended()
	// Again whether it is paused: the program may have taken its time.
	if !whole || !e.intercepts(app, policy, dst) {
		return in, out, false
	}
	q, seen := e.request(f, r, dst, h.ServerName, seq)
	q.ALPN, q.ECH, q.Client, q.Up, q.Ended, q.Ours, q.Redial = h.ALPN, h.ECH, in, out, ended, ours, redial
	var up net.Conn
	var err error
	switch {
	case e.hidesName(app, h, known, dst):
		in, up, done, err = e.mitm.Hidden(*q)
	case h.ECH && e.mitm.OwnKeyFor(h.ServerName):
		seen()
		in, up, done, err = e.mitm.Hidden(*q)
	case e.mitm.Wants(app, policy, h.ServerName):
		seen()
		up, done, err = e.mitm.Intercept(*q)
	case e.mitm.Exposes(app, h.ServerName, h.ECH):
		out.Close()
		err = mitm.ErrExposes
	default:
		return in, out, false
	}
	if err != nil {
		e.change(seq, func(r *Record) { r.Error = err.Error() }) // before the program sees the end
		if in != nil {
			in.Close()
		}
		return nil, nil, true
	}
	return in, up, done
}

// request is what the proxy is told of a connection to the site name. seen adds
// what is known of a name that the app does not hide.
func (e *Engine) request(f decide.Flow, r route, dst netip.AddrPort, name string, seq uint64) (q *mitm.Request, seen func()) {
	app := f.App
	q = &mitm.Request{App: app, Policy: e.opener(r.v), Dst: dst.String(), Name: name,
		PolicyOf: func(site string) int {
			by := e.openerOf(app, dst, site)
			if by < 0 && r.v.Redirect == "" {
				return config.Led(by) // this connection was not led elsewhere
			}
			return by
		},
		Later: func(ctx context.Context) (net.Conn, mitm.Ask, error) {
			names := f.Names
			if q.Seen && e.sniffs(names, false, dst) {
				// Its name is known: read again, it could be decided without
				// one when it is not sent soon, past the name's policy.
				names = e.namedBy(app, name)
			}
			c, _, err := e.dialAs(ctx, app, names, false, dst)
			return c, nil, err // Ask and AskTo go by the policies of now
		},
		Began: func() uint64 {
			e.change(seq, func(r *Record) { r.Intercepted, r.Conn = true, seq })
			return seq
		}}
	other := &elsewhere{e: e, f: f, dst: dst} // kept with the requests: nothing of the connection
	q.Elsewhere = other
	seen = func() {
		q.Seen, q.Ask, other.said = true, e.askFor(app, name), name
		if r.v.Redirect != "" {
			q.To, q.AskTo = e.ledSite(f, r.v, name)
		}
	}
	return q, seen
}

// interceptPlain is intercept for a connection without TLS, which says the
// site in its first request. end is for ledOpen.
func (e *Engine) interceptPlain(f decide.Flow, r route, dst netip.AddrPort, in, out net.Conn, seq uint64, ours func() bool, end func()) (_, _ net.Conn, done bool) {
	if e.mitm == nil || !e.reads(f.App) || !e.mitm.On(e.opener(r.v)) && (r.v.Policy == 0 || !e.mitm.On(config.Led(r.v.Policy))) {
		return in, out, false
	}
	req, ok, in, out := sniff.SniffPlain(in, out)
	ended := e.mitm.Ended()
	if !ok || !e.reads(f.App) {
		return in, out, false
	}
	if r.v.Redirect == "" && r.v.Policy != 0 {
		// It went by the name of the site that a rule leads this one to.
		one := f
		one.Names = []string{req.Host}
		still := e.unchanged()
		if v := e.planOr(one, false).v; v.Policy == r.v.Policy && v.Redirect != "" {
			if to := e.names.ledBy(dst.Addr(), req.Host, v); to != "" && (v.RedirectPort == 0 || v.RedirectPort == int(dst.Port())) {
				r.v = v.Led(to)
				defer e.ledOpen(still, &openFlow{f: one, v: r.v, end: end})()
			}
		}
	}
	if !e.mitm.WantsPlain(f.App, e.opener(r.v), req.Host) {
		return in, out, false
	}
	q, seen := e.request(f, r, dst, req.Host, seq)
	q.Client, q.Up, q.Ended, q.Ours = in, out, ended, ours
	seen()
	if req.Absolute && q.To == "" {
		return in, out, false // the server is asked as a proxy, and has to see that
	}
	done, err := e.mitm.InterceptPlain(*q)
	if err != nil {
		e.change(seq, func(r *Record) { r.Error = err.Error() }) // before the program sees the end
		in.Close()
	}
	return in, out, done
}

// ledSite is where the redirect: rule that v names leads the site that a
// connection says it is for, and how to ask about it: as the rule's policy
// asks. "": the rule is not about that site, but about another one at the
// address, which would be taken for it.
func (e *Engine) ledSite(f decide.Flow, v decide.Verdict, name string) (string, mitm.Ask) {
	f.Names = []string{name}
	if now := e.planOr(f, false).v; now.Policy != v.Policy || !now.Leads(v.Redirect) {
		return "", nil
	}
	return v.Redirect, func(ctx context.Context, network string, q []byte) []byte {
		server := e.resolverFor(f) // the network may have changed
		resp, _ := e.answerIn(asOwn(ctx), time.Now(), f.App, server, network, q, &ledFlow{f, v.Redirect}, 2)
		return resp
	}
}

// openable is the answer to a lookup of app as the app gets it: without the
// keys that would hide the name of a site that is intercepted
// (config.MITM.OpenECH). Those are kept for Snake's own connection.
func (e *Engine) openable(app config.App, rec Record, resp []byte) []byte {
	if resp == nil || !e.reads(app) {
		return resp
	}
	return e.mitm.StripECH(app, e.opener(rec.Verdict), rec.Name, resp)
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
	if !begins {
		return in, false
	}
	if e.hidesName(app, h, known, dst) {
		return in, e.opensHidden(app) && e.mitm.HiddenQUIC(app, policy, h.ServerName)
	}
	return in, e.mitm.DropsQUIC(context.Background(), app, policy, h.ServerName, e.askFor(app, h.ServerName)) ||
		e.mitm.Bare(app, h.ServerName) // over TCP it is seen whether it can hide it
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
	find := func() (server netip.AddrPort) {
		server, ok := e.names.resolverOf(name)
		if !ok && e.real != nil {
			if all := e.real(); len(all) > 0 {
				server = netip.AddrPortFrom(all[0].Unmap(), 53)
			}
		}
		return server
	}
	if !find().IsValid() {
		return nil
	}
	return func(ctx context.Context, network string, q []byte) []byte {
		server := find() // the network may have changed
		if !server.IsValid() {
			return nil
		}
		resp, _ := e.answer(asOwn(ctx), app, server, network, q)
		return resp
	}
}
