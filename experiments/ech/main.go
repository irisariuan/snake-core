package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/sni"
	"golang.org/x/net/dns/dnsmessage"
)

const net3 = "203.0.113."

var (
	way  = flag.String("way", "none", "none, strip, dohblock, dohopen, refuse, ownkey, core")
	dir  = flag.String("dir", ".", "certificates and log")
	list = map[string]bool{"listed.example": true, "listed2.example": true}

	hosts = map[string]string{ // last byte of the address
		"front.example": "10", "listed.example": "10", "listed2.example": "10", "unlisted.example": "10", "hrr.example": "10", "stale.example": "10",
		"plain.example": "11", "doh.example": "54",
		"www.gstatic.com": "11"} // Chrome tries an automatic DNS server with this one

	realCfg, oldCfg []byte
	realKey, oldKey *ecdh.PrivateKey
	ownCfg          = map[string][]byte{} // by front
	ownKey          = map[string]*ecdh.PrivateKey{}
	pubCA, snakeCA  *ca
	roots           = x509.NewCertPool()
)

// ---- log

var (
	logMu sync.Mutex
	logF  *os.File
	t0    = time.Now()
)

func ev(kind string, kv ...any) {
	m := map[string]any{"t": time.Since(t0).Milliseconds(), "ev": kind}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	b, _ := json.Marshal(m)
	logMu.Lock()
	logF.Write(append(b, '\n'))
	logMu.Unlock()
}

// ---- certificates

type ca struct {
	c *x509.Certificate
	k *ecdsa.PrivateKey
	m sync.Map
}

func newCA(cn string) *ca {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	t := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(1000 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		log.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	os.WriteFile(*dir+"/"+cn+".pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	return &ca{c: c, k: k}
}

func (a *ca) leaf(name string) *tls.Certificate {
	if c, ok := a.m.Load(name); ok {
		return c.(*tls.Certificate)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	t := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(300 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if name == "doh.example" {
		t.IPAddresses = []net.IP{net.ParseIP(net3 + "54")}
	}
	der, _ := x509.CreateCertificate(rand.Reader, t, a.c, &k.PublicKey, a.k)
	c := &tls.Certificate{Certificate: [][]byte{der, a.c.Raw}, PrivateKey: k}
	a.m.Store(name, c)
	return c
}

// ---- DNS

func answer(q []byte, via string, strip bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	qu, err := p.Question()
	if err != nil {
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(qu.Name.String(), "."))
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: true, RecursionAvailable: true}, Questions: []dnsmessage.Question{qu}}
	host, ok := hosts[name]
	rh := dnsmessage.ResourceHeader{Name: qu.Name, Type: qu.Type, Class: qu.Class, TTL: 300}
	stripped := false
	switch {
	case !ok:
		m.RCode = dnsmessage.RCodeNameError
	case qu.Type == dnsmessage.TypeA:
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.AResource{A: [4]byte(net.ParseIP(net3 + host).To4())}})
	case qu.Type == dnsmessage.TypeHTTPS && host == "10" && name != "front.example":
		cfg := realCfg
		if name == "stale.example" {
			cfg = oldCfg
		}
		r := &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName("."),
			Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamALPN, Value: []byte("\x02h2\x02h3")}, {Key: dnsmessage.SVCParamECH, Value: listOf(cfg)}}}}
		if strip && list[name] {
			r.Params, stripped = r.Params[:1], true
		}
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: rh, Body: r})
	}
	ev("dns", "via", via, "name", name, "type", strings.TrimPrefix(qu.Type.String(), "Type"), "stripped", stripped)
	b, err := m.Pack()
	if err != nil {
		log.Print(err)
	}
	if core != nil && via == "system" {
		asked.Store(name, true)
		b = core.StripECH(program, 0, name, b)
	}
	return b
}

func serveDNS() {
	strip := *way == "strip" || *way == "dohblock" || *way == "dohopen"
	u, err := net.ListenPacket("udp", net3+"53:53")
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		b := make([]byte, 2000)
		for {
			n, a, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			if r := answer(b[:n], "system", strip); r != nil {
				u.WriteTo(r, a)
			}
		}
	}()
}

func dohHandler(strip bool, via string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q []byte
		if r.Method == "POST" {
			q, _ = io.ReadAll(r.Body)
		} else {
			q, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		}
		a := answer(q, via, strip)
		if a == nil {
			http.Error(w, "bad", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(a)
	})
}

// ---- the sites

func serveOrigins() {
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.WriteHeader(404)
			return
		}
		ev("page", "site", r.TLS.ServerName, "ech", r.TLS.ECHAccepted, "host", r.Host)
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, "<title>t</title><body>site=%s ech=%v</body>", r.TLS.ServerName, r.TLS.ECHAccepted)
	})
	for h, handler := range map[string]http.Handler{"10": page, "11": page, "54": dohHandler(false, "doh")} {
		base := &tls.Config{NextProtos: []string{"h2", "http/1.1"}, GetCertificate: func(i *tls.ClientHelloInfo) (*tls.Certificate, error) {
			n := i.ServerName
			if n == "" {
				n = "doh.example"
			}
			if _, ok := hosts[n]; !ok {
				return nil, errors.New("not here")
			}
			return pubCA.leaf(n), nil
		}}
		if h == "10" {
			base.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: realCfg, PrivateKey: realKey.Bytes(), SendAsRetry: true}}
			hrr := base.Clone()
			hrr.CurvePreferences = []tls.CurveID{tls.CurveP384}
			base.GetConfigForClient = func(i *tls.ClientHelloInfo) (*tls.Config, error) {
				if i.ServerName == "hrr.example" {
					return hrr, nil
				}
				return nil, nil
			}
		}
		l, err := net.Listen("tcp", "127.0.1."+h+":443")
		if err != nil {
			log.Fatal(err)
		}
		s := &http.Server{Handler: handler, TLSConfig: base, ErrorLog: log.New(io.Discard, "", 0)}
		go s.ServeTLS(l, "", "")
	}
}

// ---- Snake

// wire notes the hello that leaves this device: what the network sees.
type wire struct {
	net.Conn
	why  string
	buf  []byte
	done bool
}

func (w *wire) CloseWrite() error { return w.Conn.(*net.TCPConn).CloseWrite() }
func (w *wire) Write(b []byte) (int, error) {
	if !w.done {
		w.buf = append(w.buf, b...)
		h, err := sni.ParseHello(w.buf)
		if !errors.Is(err, sni.ErrNeedMore) {
			w.done = true
			ev("wire", "sees", h.ServerName, "ech_ext", h.ECH, "why", w.why)
		}
	}
	return w.Conn.Write(b)
}

func dial(host, why string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", "127.0.1."+host+":443", 3*time.Second)
	if err != nil {
		return nil, err
	}
	return &wire{Conn: c, why: why}, nil
}

// readMsg reads one handshake message and returns it with all bytes read.
func readMsg(c io.Reader, skipCCS bool) (m, raw []byte, err error) {
	for {
		hd := make([]byte, 5)
		if _, err = io.ReadFull(c, hd); err != nil {
			return nil, raw, err
		}
		b := make([]byte, int(hd[3])<<8|int(hd[4]))
		if _, err = io.ReadFull(c, b); err != nil {
			return nil, raw, err
		}
		raw = append(append(raw, hd...), b...)
		if hd[0] == 20 && skipCCS {
			continue
		}
		if hd[0] != 22 {
			return nil, raw, fmt.Errorf("record type %d: % x", hd[0], b[:min(len(b), 8)])
		}
		m = append(m, b...)
		if len(m) >= 4 && len(m) >= 4+(int(m[1])<<16|int(m[2])<<8|int(m[3])) {
			return m, raw, nil
		}
	}
}

type replay struct {
	net.Conn
	r io.Reader
}

func (r replay) Read(b []byte) (int, error) { return r.r.Read(b) }
func again(c net.Conn, raw []byte) net.Conn {
	return replay{c, io.MultiReader(bytes.NewReader(raw), c)}
}

func join(a, b net.Conn) {
	go func() { io.Copy(b, a); b.Close() }()
	io.Copy(a, b)
	a.Close()
}

// front is what a probe told of a name: the real keys of an outer name.
type front struct {
	cfgs []echConfig
	list []byte
}

var fronts sync.Map // name -> *front (nil: none)

// probe asks the server behind a connection for its keys, with a key made up
// for the name seen: it turns that down and sends its own, vouched for by
// its certificate. No lookup, and no name that is not in the hello already.
func probe(name, host string) *front {
	if f, ok := fronts.Load(name); ok {
		return f.(*front)
	}
	var f *front
	if raw, err := dial(host, "probe"); err == nil {
		cfg, _ := newKey(0, name)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = tls.Client(raw, &tls.Config{ServerName: "invalid.invalid", RootCAs: roots, MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: listOf(cfg)}).HandshakeContext(ctx)
		cancel()
		raw.Close()
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) && len(rej.RetryConfigList) > 0 {
			if cs, err := parseList(rej.RetryConfigList); err == nil && len(cs) > 0 {
				f = &front{cs, rej.RetryConfigList}
			}
		}
		ev("probe", "name", name, "front", f != nil, "err", fmt.Sprint(err))
	}
	fronts.Store(name, f)
	return f
}

func snake(c net.Conn, host string) {
	if core != nil {
		carryCore(c, host)
		return
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	m, raw, err := readMsg(c, false)
	c.SetReadDeadline(time.Time{})
	if err != nil || m[0] != 1 {
		return
	}
	h, _, err := parseHello(m[4:])
	if err != nil {
		return
	}
	name, e := h.name(), h.outerECH()
	id := -1
	if e != nil {
		id = int(e.id)
	}
	ev("hello", "to", host, "sni", name, "ech_ext", e != nil, "id", id)
	if host == "54" {
		switch *way {
		case "dohblock":
			ev("doh_blocked")
			return
		case "dohopen":
			t := tls.Server(again(c, raw), &tls.Config{Certificates: []tls.Certificate{*snakeCA.leaf("doh.example")}, NextProtos: []string{"h2", "http/1.1"}})
			if err := t.Handshake(); err != nil {
				ev("doh_refused_cert", "err", err.Error())
				return
			}
			one := &oneConn{c: t, done: make(chan bool)}
			s := &http.Server{Handler: dohHandler(true, "doh-opened"), TLSConfig: &tls.Config{NextProtos: []string{"h2"}}}
			s.ConnState = func(_ net.Conn, st http.ConnState) {
				if st == http.StateClosed {
					close(one.done)
				}
			}
			ev("doh_opened")
			s.Serve(one)
			return
		}
	}
	if list[name] {
		open(again(c, raw), name, host, nil)
		return
	}
	if e != nil && (*way == "refuse" || *way == "ownkey") {
		if f := probe(name, host); f != nil {
			hidden(c, m, raw, h, e, name, host, f)
			return
		}
	}
	up, err := dial(host, "pass")
	if err != nil {
		return
	}
	join(again(c, raw), up)
}

type oneConn struct {
	c    net.Conn
	n    int
	done chan bool
}

func (o *oneConn) Accept() (net.Conn, error) {
	if o.n++; o.n == 1 {
		return o.c, nil
	}
	<-o.done
	return nil, io.EOF
}
func (o *oneConn) Close() error   { return nil }
func (o *oneConn) Addr() net.Addr { return o.c.LocalAddr() }

// let: until when one hello with a front's real key is left alone. (Per front
// here; Snake would keep it per program too.)
var let sync.Map

// counted notices a program that sends more than an alert after its hello.
type counted struct {
	net.Conn
	sent, most int
	more       func()
}

func (c *counted) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.sent += n; c.sent > c.most && c.more != nil {
		c.more()
		c.more = nil
	}
	return n, err
}

// distrusts is a program that uses ECH and does not know Snake's authority.
func distrusts() {
	for _, n := range []string{"unlisted.example", "listed.example"} {
		c, err := tls.Dial("tcp", net3+"10:443", &tls.Config{ServerName: n, RootCAs: roots, EncryptedClientHelloConfigList: listOf(realCfg)})
		if err == nil {
			c.Close()
		}
		ev("distrusting_program", "site", n, "err", fmt.Sprint(err))
	}
}

// hidden handles a hello whose name is that of a front.
func hidden(c net.Conn, m, raw []byte, h *hello, e *outerECH, name, host string, f *front) {
	if *way == "ownkey" {
		var op opener
		if in, err := op.open(ownCfg[name], ownKey[name], m[4:]); err == nil {
			ev("opened_inner", "inner", in.name(), "listed", list[in.name()])
			if list[in.name()] {
				open(again(c, raw), in.name(), host, []tls.EncryptedClientHelloKey{{Config: ownCfg[name], PrivateKey: ownKey[name].Bytes()}})
				return
			}
			forward(c, h, in, &op, name, host, f)
			return
		}
	}
	real := false
	for _, x := range f.cfgs {
		real = real || x.id == e.id
	}
	if !real { // made up (GREASE), or a key the front no longer has
		// The front answers an old key with its new ones, and the program
		// tries again with those, once: turned down again, it gives up. A
		// program that made the key up goes on instead.
		up, err := dial(host, "pass")
		if err != nil {
			return
		}
		let.Store(name, time.Now().Add(5*time.Second))
		n := &counted{Conn: again(c, raw), most: len(raw) + 200, more: func() { let.Delete(name) }}
		join(n, up)
		ev("not_the_fronts_key", "sni", name, "id", e.id, "sent", n.sent-len(raw))
		return
	}
	if t, ok := let.LoadAndDelete(name); ok && time.Now().Before(t.(time.Time)) {
		ev("second_try_let_through", "sni", name)
		if up, err := dial(host, "pass"); err == nil {
			join(again(c, raw), up)
		}
		return
	}
	conf := &tls.Config{Certificates: []tls.Certificate{*snakeCA.leaf(name)}, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}
	if *way == "ownkey" {
		conf.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: ownCfg[name], PrivateKey: ownKey[name].Bytes(), SendAsRetry: true}}
	}
	t := tls.Server(again(c, raw), conf)
	t.SetDeadline(time.Now().Add(5 * time.Second))
	err := t.Handshake()
	n := 0
	if err == nil {
		n, err = t.Read(make([]byte, 100))
	}
	ev("refused_ech", "front", name, "retry", *way == "ownkey", "client_said", fmt.Sprint(err), "app_data", n)
}

// forward gives an unlisted site's hello on, hidden again with the front's
// real key. The TLS stays between the program and the site.
func forward(c net.Conn, outer, in *hello, op *opener, name, host string, f *front) {
	in1 := msg(1, in.body(in.sid))
	for try := 0; try < 2; try++ {
		s, err := newSealer(f.cfgs[0])
		if err != nil {
			ev("forward_err", "err", err.Error())
			return
		}
		body, err := s.seal(outer, in, false)
		if err != nil {
			ev("forward_err", "err", err.Error())
			return
		}
		up, err := dial(host, "resealed")
		if err != nil {
			return
		}
		up.Write(record(msg(1, body), 1))
		sh, raw, err := readMsg(up, true)
		if err != nil || sh[0] != 2 {
			ev("forward_err", "err", fmt.Sprint("server: ", err))
			up.Close()
			return
		}
		n := 4 + (int(sh[1])<<16 | int(sh[2])<<8 | int(sh[3]))
		if bytes.Equal(sh[6:38], hrrRandom) {
			hrr := bytes.Clone(sh[:n])
			c.Write(raw)
			m2, _, err := readMsg(c, true)
			if err != nil {
				ev("forward_err", "err", "second hello: "+err.Error())
				up.Close()
				return
			}
			o2, _, err := parseHello(m2[4:])
			if err != nil {
				return
			}
			ev("second_hello", "exts1", fmt.Sprint(types(in)), "exts2", fmt.Sprint(types(o2)))
			i2, err := op.open(nil, nil, m2[4:])
			if err != nil {
				ev("forward_err", "err", "opening the second hello: "+err.Error())
				up.Close()
				return
			}
			b2, err := s.seal(o2, i2, true)
			if err != nil {
				return
			}
			up.Write(append([]byte{20, 3, 3, 0, 1, 1}, record(msg(1, b2), 3)...))
			if sh, raw, err = readMsg(up, true); err != nil {
				ev("forward_err", "err", "after retry: "+err.Error())
				up.Close()
				return
			}
			n = 4 + (int(sh[1])<<16 | int(sh[2])<<8 | int(sh[3]))
			ok, _ := accepted(sh[:n], in1, hrr, msg(1, i2.body(i2.sid)))
			ev("forwarded", "inner", in.name(), "accepted", ok, "hrr", true)
			c.Write(raw)
			join(c, up)
			return
		}
		ok, err := accepted(sh[:n], in1, nil, nil)
		ev("forwarded", "inner", in.name(), "accepted", ok, "hrr", false)
		if !ok { // the front has new keys: ask for them, once
			up.Close()
			fronts.Delete(name)
			if f = probe(name, host); f == nil {
				return
			}
			continue
		}
		c.Write(raw)
		join(c, up)
		return
	}
}

// open is interception as it is today: Snake's own TLS to the site, with the
// site's ECH, and its certificate for the program.
func open(c net.Conn, name, host string, keys []tls.EncryptedClientHelloKey) {
	raw, err := dial(host, "snake's own")
	if err != nil {
		return
	}
	site := tls.Client(raw, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, EncryptedClientHelloConfigList: listOf(realCfg)})
	if err := site.Handshake(); err != nil {
		ev("open_err", "err", err.Error())
		return
	}
	defer site.Close()
	t := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*snakeCA.leaf(name)}, NextProtos: []string{"http/1.1"}, EncryptedClientHelloKeys: keys})
	if err := t.Handshake(); err != nil {
		ev("open_err", "err", "program: "+err.Error())
		return
	}
	ev("intercepted", "site", name, "program_ech", t.ConnectionState().ECHAccepted, "site_ech", site.ConnectionState().ECHAccepted)
	cr, sr := bufio.NewReader(t), bufio.NewReader(site)
	for {
		r, err := http.ReadRequest(cr)
		if err != nil {
			return
		}
		if r.Write(site) != nil {
			return
		}
		resp, err := http.ReadResponse(sr, r)
		if err != nil {
			return
		}
		b, _ := io.ReadAll(resp.Body)
		b = bytes.Replace(b, []byte("site="), []byte("SNAKE-OPENED site="), 1)
		resp.Body, resp.ContentLength, resp.TransferEncoding = io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
		if resp.Write(t) != nil {
			return
		}
	}
}

func serveSnake() {
	for _, h := range []string{"10", "11", "54"} {
		l, err := net.Listen("tcp", net3+h+":443")
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go snake(c, h)
			}
		}()
		u, err := net.ListenPacket("udp", net3+h+":443")
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			b := make([]byte, 2000)
			seen := map[string]bool{}
			for {
				n, a, err := u.ReadFrom(b)
				if err != nil {
					return
				}
				if seen[a.String()] {
					continue
				}
				seen[a.String()] = true
				var cs sni.CryptoStream
				if ps, err := sni.ParseDatagram(b[:n]); err == nil {
					for _, p := range ps {
						cs.Add(p)
					}
				}
				p := cs.PartialHello()
				ev("quic_dropped", "to", h, "sni", p.ServerName, "ech_ext", p.ECH)
			}
		}()
	}
}

func main() {
	flag.Parse()
	var err error
	if logF, err = os.Create(*dir + "/events.jsonl"); err != nil {
		log.Fatal(err)
	}
	pubCA, snakeCA = newCA("public"), newCA("snake")
	roots.AddCert(pubCA.c)
	realCfg, realKey = newKey(77, "front.example")
	oldCfg, oldKey = newKey(76, "front.example")
	ownCfg["front.example"], ownKey["front.example"] = newKey(201, "front.example")
	if *way == "core" {
		startCore()
	}
	serveOrigins()
	serveDNS()
	serveSnake()
	if core != nil {
		acceptCore()
	} else {
		distrusts()
		fronts.Clear()
	}
	os.WriteFile(*dir+"/ready", nil, 0o644)
	select {}
}

func types(h *hello) (t []uint16) {
	for _, e := range h.exts {
		t = append(t, e.typ)
	}
	return
}
