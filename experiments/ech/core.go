package main

// Way "core": Snake's real code (packages mitm and shared/mitm) in place of
// this lab's own sketch of it, for both ways together: the key left out of
// the system's DNS answers, and Snake's own key.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/mitm"
	"github.com/irisariuan/snake-core/shared/sni"
)

var (
	core    *mitm.Proxy
	program = config.App{Path: "/browser"}
	asked   sync.Map // names that the system's DNS was asked for
)

// startCore is called before the lab's servers begin.
func startCore() {
	core = &mitm.Proxy{Path: *dir + "/ca.pem", Roots: roots}
	err := core.Configure(config.MITM{On: true, OpenECH: true, SiteRules: []string{"replace:listed.example;text:site=;to:SNAKE-OPENED site=", "replace:listed2.example;text:site=;to:SNAKE-OPENED site="}}, nil)
	if err != nil {
		log.Fatal(err)
	}
	// The browser trusts this one.
	os.WriteFile(*dir+"/snake.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: core.CA().Cert.Raw}), 0o644)
}

// acceptCore has the browser known as one that accepts the certificate: a
// listed site without ECH does that.
func acceptCore() {
	r := x509.NewCertPool()
	r.AddCert(core.CA().Cert)
	c, err := tls.Dial("tcp", net3+"10:443", &tls.Config{ServerName: "listed.example", RootCAs: r})
	if err != nil {
		log.Fatal(err)
	}
	io.WriteString(c, "GET / HTTP/1.0\r\nHost: listed.example\r\n\r\n")
	io.ReadAll(c)
	c.Close()
	time.Sleep(100 * time.Millisecond)
}

// carryCore is engine.intercept.
func carryCore(c net.Conn, host string) {
	defer c.Close()
	h, whole, in := sni.TCPHello(c)
	ev("hello", "to", host, "sni", h.ServerName, "ech_ext", h.ECH)
	up, err := dial(host, "core")
	if err != nil {
		return
	}
	redial := func(context.Context) (net.Conn, error) { return dial(host, "core") }
	_, known := asked.Load(h.ServerName)
	known = known || core.Bare(program, h.ServerName)
	r := mitm.Request{App: program, Name: h.ServerName, ALPN: h.ALPN, ECH: h.ECH, Dst: host, Seen: known, Client: in, Up: up, Redial: redial}
	done := false
	switch {
	case !whole:
	case h.ECH && (!known || core.OwnKeyFor(h.ServerName)):
		in, up, done, err = core.Hidden(r)
		ev("core_hidden", "sni", h.ServerName, "done", done, "err", errText(err))
	case core.Wants(program, 0, h.ServerName):
		up, done, err = core.Intercept(r)
		ev("core_plain", "sni", h.ServerName, "done", done, "err", errText(err))
	case core.Exposes(program, h.ServerName, h.ECH):
		ev("core_exposes", "sni", h.ServerName)
		up.Close()
		return
	}
	if done || err != nil {
		return
	}
	join(in, up)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
