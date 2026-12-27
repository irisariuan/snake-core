package engine

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/shared/config"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
	"github.com/irisariuan/snake-core/shared/sni"
)

// Fake responses (fake: lines of interception, package shared/sitelist): the
// proxy answers requests itself. Where it answers every request to a site,
// nothing is opened to the site. Where it answers some, the site is needed for
// the others only: a site that cannot be reached, or whose name does not
// exist, is no reason not to answer them.

// standIn is what the lookup of such a name is answered with when nobody knows
// the name. It is of a range that no network uses (RFC 2544), stands for all
// these sites, and is not dialled unless a resolver gave it for the name. The
// connection itself tells which site it is for.
var standIn = netip.AddrFrom4([4]byte{198, 19, 0, 1})

// failedLife is how long standIn counts in the program when the lookup failed:
// the name may well exist.
const failedLife = 5 * time.Second

// helloWait is how long a program may take to say which site it means.
const helloWait = 30 * time.Second

// unnamedWait is how long one without TLS may, where that may not matter.
const unnamedWait = 2 * time.Second

// fakes reports whether some requests, and whether all, of app to a site are
// answered by the proxy itself, by the lines of a policy.
func (e *Engine) fakes(app config.App, policy int, name string) (some, all bool) {
	if name == "" || !e.intercepts(app, policy, netip.AddrPortFrom(standIn, 443)) {
		return false, false
	}
	return e.mitm.Fakes(app, policy, name)
}

// standing marks the context of a lookup whose answer goes through standFor.
type standing struct{}

// standType is the type a lookup asks for, if standFor answers such.
func standType(q []byte) (dnsmessage.Type, bool) {
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return 0, false
	}
	qu, err := p.Question()
	if err != nil {
		return 0, false
	}
	switch qu.Type {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, typeSVCB, typeHTTPS:
		return qu.Type, true
	}
	return 0, false
}

// standFor is resp, the answer to the lookup q that rec tells of, or one that
// leads to the proxy, when nobody knows the name and it answers for it.
func (e *Engine) standFor(app config.App, q, resp []byte, rec Record) []byte {
	unknown, failed := unknownName(resp)
	if !unknown && !failed {
		return resp
	}
	life := ledLife
	if failed {
		life = failedLife
	}
	var p dnsmessage.Parser
	if h, err := p.Start(resp); err != nil || h.RCode != dnsmessage.RCodeNameError {
		// The name may well exist, or has addresses of another kind: only
		// where the site is not needed at all.
		unknown = false
	}
	if rec.Name == "" || rec.Via == "block" || rec.Verdict.Blocked || rec.Verdict.Action == config.ActionBlock {
		return resp
	}
	if some, all := e.fakes(app, e.opener(rec.Verdict), rec.Name); !some || !unknown && !all {
		return resp
	}
	h, err := p.Start(q)
	if err != nil {
		return resp
	}
	qu, err := p.Question()
	if err != nil {
		return resp
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true}, Questions: []dnsmessage.Question{qu}}
	switch qu.Type {
	case dnsmessage.TypeA:
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: qu.Name, Type: qu.Type, Class: qu.Class, TTL: uint32(life / time.Second)},
			Body: &dnsmessage.AResource{A: standIn.As4()}}}
	case dnsmessage.TypeAAAA, typeSVCB, typeHTTPS: // the name is there, but has none
	default:
		return resp
	}
	b, err := m.Pack()
	if err != nil {
		return resp
	}
	return b
}

// tcpUnnamed takes a connection to standIn, which only itself can say the
// site of. What the proxy does not answer ends here, unless a resolver gave
// this address: another Snake, a router's say, may use it too.
func (e *Engine) tcpUnnamed(app config.App, dst netip.AddrPort, accept func() (net.Conn, error), reject func()) {
	if dst.Port() != 80 && dst.Port() != 443 {
		reject()
		return
	}
	in, err := accept()
	if err != nil {
		return
	}
	var name string
	if dst.Port() == 80 {
		var r sni.Request
		r, _, in = sni.HTTP(in, helloWait)
		name = r.Host
	} else {
		name, in = sni.TCP(in)
	}
	if name == "" {
		in.Close()
		return
	}
	chain := e.askedNames(app, standIn, name)
	if chain == nil {
		chain = e.namedBy(app, name)
	}
	e.tcp(app, chain, false, dst, func() (net.Conn, error) { return in, nil }, func() { in.Close() })
}

// stands reports whether a connection to dst by the names in chain is to
// standIn as this device gave it out.
func (e *Engine) stands(app config.App, chain []string, dst netip.AddrPort) bool {
	return dst.Addr().Unmap() == standIn && (len(chain) == 0 || e.askedNames(app, standIn, chain[0]) == nil)
}

// askedNames are the names of a lookup of name that led to addr, nil when
// there was none.
func (e *Engine) askedNames(app config.App, addr netip.Addr, name string) []string {
	if app.Device != "" {
		if n := e.deviceNames(app.Device); n.asked(addr, name) {
			return n.getNamed(addr, name)
		}
	}
	if e.names.asked(addr, name) {
		return e.names.getNamed(addr, name)
	}
	return nil
}

// fake has the proxy answer a connection for which nothing was opened to the
// site; needed: it has to answer every request to the site, or the site is to
// be opened after all. done: the connection is over. Otherwise in is the
// program's connection with nothing of it missing.
func (e *Engine) fake(app config.App, policy int, known []string, dst netip.AddrPort, rec Record, needed bool, accept func() (net.Conn, error)) (in net.Conn, done bool) {
	in, err := accept()
	if err != nil {
		if rec.Error = err.Error(); errors.Is(err, capture.ErrAbandoned) {
			rec.Abandoned, rec.Error = true, ""
			e.recordAbandoned(rec)
			return nil, true
		}
		e.record(rec)
		return nil, true
	}
	h, whole, in := sni.TCPHello(in)
	ended := e.mitm.Ended() // before fakes looks whether it is paused
	some, all := e.fakes(app, policy, h.ServerName)
	if !whole || e.hidesName(app, h, known, dst) || !some || needed && !all {
		return in, false
	}
	if h.ECH && e.mitm.OwnKeyFor(h.ServerName) {
		return in, false // maybe a hidden name, which intercept finds out with the site
	}
	rec.Via, rec.Straight, rec.Faked, rec.Error = "block", false, true, ""
	if rec.Name == "" || h.ServerName != rec.Name && !strings.HasPrefix(rec.Name, h.ServerName+".") {
		rec.Name = h.ServerName
	}
	began := false
	_, done, err = e.mitm.Intercept(mitm.Request{App: app, Policy: policy, Name: h.ServerName, ALPN: h.ALPN, ECH: h.ECH, Client: in, Ended: ended,
		Began: func() uint64 {
			began, rec.Intercepted = true, true
			seq := e.record(rec)
			e.change(seq, func(r *Record) { r.Conn = seq }) // its requests are shown with it
			return seq
		}})
	if !done {
		return in, false
	}
	if !began {
		rec.Faked = false
		if err != nil {
			rec.Error = err.Error()
		}
		e.record(rec)
	}
	in.Close()
	return nil, true
}
