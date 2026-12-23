package engine

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/sni"
)

// Redirect[mode=browser]: rules (decide.Verdict.SendTo): this device answers
// for the site in front, and tells the browser that the page is at the other
// one. Nobody is asked for the old name, which may not exist any more: its
// lookup leads to sendAddr, where the engine reads from the connection itself
// which site it is for. Only web pages can be answered; whatever else goes to
// the site is refused, and nothing of it leaves the device.

// sendAddr stands for all these sites. It is of a range that no network uses
// (RFC 2544), like the capture's own addresses, and never dialled.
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

// siteOf reads from the start of a connection to a web server which site it is
// for ("": it does not say), and returns it with nothing missing.
func siteOf(port uint16, in net.Conn) (string, net.Conn) {
	switch port {
	case 80:
		return sni.HTTP(in)
	case 443:
		return sni.TCP(in)
	}
	return "", in
}

// tcpUnnamed takes a connection to sendAddr, which only itself can say the
// site of. What no rule sends on (any more) ends here.
func (e *Engine) tcpUnnamed(app config.App, dst netip.AddrPort, accept func() (net.Conn, error), reject func()) {
	if dst.Port() != 80 && dst.Port() != 443 {
		reject()
		return
	}
	in, err := accept()
	if err != nil {
		return
	}
	name, in := siteOf(dst.Port(), in)
	if name == "" {
		in.Close()
		return
	}
	e.tcp(app, e.namedBy(app, name), dst, func() (net.Conn, error) { return in, nil }, func() { in.Close() })
}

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
	name, in := siteOf(dst.Port(), in)
	if name != "" && (len(chain) == 0 || name != chain[0]) {
		// Of the sites at this address it means another one.
		e.tcp(app, e.namedBy(app, name), dst, func() (net.Conn, error) { return in, nil }, func() { in.Close() })
		return
	}
	defer in.Close()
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
		in = c
	}
	in.SetDeadline(time.Now().Add(sendWait))
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(in, sendMax)))
	if err != nil {
		return // opened in advance and not needed, or no web page
	}
	rec.Sent = true
	e.record(rec)
	fmt.Fprintf(in, "HTTP/1.1 307 Temporary Redirect\r\nLocation: %s\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		sendURL(scheme, rec.Verdict.SendTo, req))
	// Closed with something unread, the answer could be lost.
	if c, ok := in.(interface{ CloseWrite() error }); ok {
		c.CloseWrite()
	}
	in.SetDeadline(time.Now().Add(sendDrain))
	io.Copy(io.Discard, io.LimitReader(in, sendMax))
}

// sendURL is the address of the page of req at the site to.
func sendURL(scheme, to string, req *http.Request) string {
	if a, err := netip.ParseAddr(to); err == nil && a.Is6() {
		to = "[" + to + "]"
	}
	uri := req.URL.RequestURI()
	if !strings.HasPrefix(uri, "/") { // OPTIONS *
		uri = "/"
	}
	var b strings.Builder
	for i := range len(uri) { // what a header line cannot hold, or not surely
		if c := uri[i]; c <= ' ' || c >= 0x7f {
			b.WriteString("%" + strings.ToUpper(strconv.FormatUint(uint64(c)|0x100, 16)[1:]))
		} else {
			b.WriteByte(c)
		}
	}
	return scheme + "://" + to + b.String()
}

var errNoCert = errors.New("this device has not been given Snake's certificate: only http:// pages can be sent on")

// sendTLS answers a connection as the site name does.
func (e *Engine) sendTLS(app config.App, name string, in net.Conn) (net.Conn, error) {
	if app.Device != "" || e.mitm == nil {
		return nil, errNoCert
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
