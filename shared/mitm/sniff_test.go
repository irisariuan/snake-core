package mitm

import (
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSniff(t *testing.T) {
	for _, c := range []struct {
		says []string
		http bool
	}{
		{[]string{"GET /chat HTTP/1.1\r\nHost: a\r\n\r\n"}, true},
		{[]string{"G", "ET /", "chat HTTP/1.", "0\n"}, true},
		{[]string{"GET /" + strings.Repeat("x", 10_000) + " HTTP/1.1\r\n"}, true},
		{[]string{"NICK snake\r\n"}, false},
		{[]string{"\x00\x01GET / HTTP/1.1\r\n"}, false},
		{[]string{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"}, false},
		{[]string{strings.Repeat("x", sniffMax+1)}, false},
		{nil, false},
	} {
		app, proxy := tlsPair(t)
		go func() {
			for _, s := range c.says {
				io.WriteString(app, s)
			}
		}()
		all := strings.Join(c.says, "")
		start := time.Now()
		conn, is := Sniff(proxy)
		if is != c.http {
			t.Errorf("%.40q: %v", all, is)
		}
		if took := time.Since(start); len(c.says) > 0 && took > sniffFor/2 || took > 2*sniffFor {
			t.Errorf("%.40q took %v", all, took)
		}
		// Nothing is lost, also of what comes later.
		go func() {
			io.WriteString(app, "later")
			app.CloseWrite()
		}()
		if b, err := io.ReadAll(conn); err != nil || string(b) != all+"later" {
			t.Errorf("%.40q: %.40q %v", all, b, err)
		}
	}
}

func tlsPair(t *testing.T) (client, server *tls.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	other, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	client = tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	leaf, err := newTestCA(t).Leaf("site.test")
	if err != nil {
		t.Fatal(err)
	}
	server = tls.Server(other, &tls.Config{Certificates: []tls.Certificate{*leaf}})
	t.Cleanup(func() { client.Close(); server.Close() })
	go client.Handshake()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	return client, server
}
