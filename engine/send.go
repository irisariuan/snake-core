package engine

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/shared/sni"
)

// Redirect[mode=browser]: rules (decide.Verdict.SendTo): this device answers
// for the site in front, and tells the browser that the page is at the other
// one. Nobody is asked for the old name, which may not exist any more: its
// lookup leads to sendAddr, where the engine reads from the connection itself
// which site it is for. Only web pages can be answered; whatever else goes to
// the site is refused, and nothing of it leaves the device.

// sendAddr stands for all these sites. It is of a range that no network uses
// (RFC 2544), like the capture's own addresses, and not dialled unless a
// resolver gave it for the name.
var sendAddr = netip.AddrFrom4([4]byte{198, 19, 0, 1})

const (
	// sendWait is how long a browser may take to ask for a page: it opens
	// connections before it needs them.
	sendWait = 30 * time.Second
	// sendDrain is how long the rest of a request is read after the answer.
	sendDrain = 2 * time.Second
	sendMax   = 1 << 20
)

// answerSend answers a lookup of name, whose verdict r sends the browser on.
// done is false for a question that is not about where to connect.
func (e *Engine) answerSend(rec Record, q []byte) (resp []byte, _ Record, done bool) {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil, rec, false
	}
	qu, err := p.Question()
	if err != nil {
		return nil, rec, false
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true}, Questions: []dnsmessage.Question{qu}}
	switch qu.Type {
	case dnsmessage.TypeA:
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: qu.Name, Type: qu.Type, Class: qu.Class, TTL: uint32(ledLife / time.Second)},
			Body: &dnsmessage.AResource{A: sendAddr.As4()}}}
		rec.Answers = []string{sendAddr.String()}
	case dnsmessage.TypeAAAA, typeSVCB, typeHTTPS:
	default:
		return nil, rec, false
	}
	if resp, err = m.Pack(); err != nil {
		return nil, rec, false
	}
	// Not kept in the list, where "block" says that the name was refused. The
	// connection is there.
	rec.Via = "block"
	return resp, rec, true
}

// tcpUnnamed takes a connection to sendAddr, which only itself can say the
// site of. What no rule sends on (any more) ends here, unless a resolver gave
// this address: another Snake, a router's say, answers so for its own rules.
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
		r, _, in = sni.HTTP(in, sendWait)
		name = r.Host
	} else {
		name, in = sni.TCP(in)
	}
	if name == "" {
		in.Close()
		return
	}
	chain := e.askedNames(app, sendAddr, name)
	if chain == nil {
		chain = e.namedBy(app, name)
	}
	e.tcp(app, chain, dst, func() (net.Conn, error) { return in, nil }, func() { in.Close() })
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

var errOther = errors.New("the connection names another site than the one looked up at this address")

// send answers a connection by the names in chain, whose verdict in rec sends
// the browser on.
func (e *Engine) send(app config.App, chain []string, dst netip.AddrPort, rec Record, accept func() (net.Conn, error), reject func()) {
	rec.Via = "block"
	if dst.Port() != 80 && dst.Port() != 443 {
		reject()
		e.record(rec)
		return
	}
	in, err := accept()
	if err != nil {
		return // the program gave up
	}
	var name string
	var req sni.Request
	var ok bool
	if dst.Port() == 80 {
		req, ok, in = sni.HTTP(in, sendWait)
		name = req.Host
		if !ok {
			in.Close() // opened in advance and not needed, or no web page
			return
		}
	} else {
		name, in = sni.TCP(in)
	}
	if name != "" && len(chain) > 0 && name != chain[0] && !strings.HasPrefix(chain[0], name+".") {
		// Of the sites at this address it means another one. But what a
		// connection says counts only for a name looked up here: it may be
		// that of the company that carries the site (ECH), and the policy
		// of the one looked up must not lose the connection by it.
		if other := e.askedNames(app, dst.Addr(), name); other != nil {
			e.tcp(app, other, dst, func() (net.Conn, error) { return in, nil }, func() { in.Close() })
			return
		}
		// Unless the same rule takes that one too: nothing goes out.
		v := e.planOr(decide.Flow{App: app, Names: e.namedBy(app, name), Dst: dst.Addr(), Network: "tcp", Port: dst.Port()}, false).v
		if v.SendTo != rec.Verdict.SendTo || v.Policy != rec.Verdict.Policy {
			in.Close()
			rec.Error = errOther.Error()
			e.record(rec)
			return
		}
	}
	defer func() { in.Close() }()
	scheme := "http"
	if dst.Port() == 443 {
		scheme = "https"
		if name == "" {
			name = dst.Addr().Unmap().String()
		}
		c, err := e.sendTLS(app, name, in)
		if err != nil {
			rec.Error = err.Error()
			e.record(rec)
			return
		}
		if req, ok, in = sni.HTTP(c, sendWait); !ok {
			return
		}
	}
	rec.Sent = true
	e.record(rec)
	in.SetDeadline(time.Now().Add(sendDrain))
	fmt.Fprintf(in, "HTTP/1.1 307 Temporary Redirect\r\nLocation: %s\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		sendURL(scheme, rec.Verdict.SendTo, req.Target))
	// Closed with something unread, the answer could be lost.
	if c, ok := in.(interface{ CloseWrite() error }); ok {
		c.CloseWrite()
	}
	io.Copy(io.Discard, io.LimitReader(in, sendMax))
}

// sendURL is the address of a page (its path and query) at the site to.
func sendURL(scheme, to, target string) string {
	if a, err := netip.ParseAddr(to); err == nil && a.Is6() {
		to = "[" + to + "]"
	}
	var b strings.Builder
	for i := range len(target) { // what a header line cannot hold, or not surely
		if c := target[i]; c <= ' ' || c >= 0x7f {
			b.WriteString("%" + strings.ToUpper(strconv.FormatUint(uint64(c)|0x100, 16)[1:]))
		} else {
			b.WriteByte(c)
		}
	}
	return scheme + "://" + to + b.String()
}

var (
	errNoCert = errors.New("this device has not been given Snake's certificate: only http:// pages can be sent on")
	errPaused = errors.New("HTTPS interception is paused: without it only http:// pages can be sent on")
)

// sendTLS answers a connection as the site name does.
func (e *Engine) sendTLS(app config.App, name string, in net.Conn) (net.Conn, error) {
	if app.Device != "" || e.mitm == nil {
		return nil, errNoCert
	}
	if _, paused := e.Paused(); paused {
		return nil, errPaused
	}
	cert, err := e.mitm.Certificate(name)
	if err != nil {
		return nil, err
	}
	c := tls.Server(in, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	in.SetDeadline(time.Now().Add(sendWait))
	if err := c.Handshake(); err != nil {
		return nil, fmt.Errorf("the app did not take Snake's certificate: %w", err)
	}
	return c, nil
}
