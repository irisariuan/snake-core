package sni

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHTTPRequest(t *testing.T) {
	const h = " HTTP/1.1\r\nHost: a.example\r\n\r\n"
	for in, want := range map[string]struct {
		host, target string
		ok           bool
	}{
		"GET /x HTTP/1.1\r\nhost:A.Example.:80\r\nX: y\r\n\r\nbody":    {"a.example", "/x", true},
		"GET http://b.example/x?y HTTP/1.1\r\nHost: c.example\r\n\r\n": {"b.example", "/x?y", true},
		"GET http://b.example?y" + h:                                   {"b.example", "/?y", true},
		"GET HTTP://b.example:80" + h:                                  {"b.example", "/", true},
		"GET /?u=http://b.example/" + h:                                {"a.example", "/?u=http://b.example/", true},
		"GET / HTTP/1.1\r\nHost: 192.0.2.1:80\r\n\r\n":                 {"192.0.2.1", "/", true},
		"GET / HTTP/1.1\nHost: [2001:db8::1]\n\n":                      {"2001:db8::1", "/", true},
		"GET /a|b%2Fc/100%" + h:                                        {"a.example", "/a|b%2Fc/100%", true},
		"OPTIONS *" + h:                                                {"a.example", "/", true},
		"GET / HTTP/1.0\r\n\r\nHost: a.example\r\n":                    {"", "/", true},
		"GET / HTTP/1.1\r\nHost: a b\r\n\r\n":                          {"", "/", true},
		"GET / HTTP/1.1\r\nHost: a.b\r\nHost: c.d\r\n\r\n":             {},
		"CONNECT a.example:443" + h:                                    {},
		"GET /a b" + h:                                                 {},
		"GET / HTTP/1.1\r\nHost: a.example\r\n":                        {},
		"no request\r\n\r\n":                                           {},
		"\x16\x03\x01":                                                 {},
		strings.Repeat("a", maxHead+5000):                              {},
	} {
		a, b := net.Pipe()
		go func() {
			io.WriteString(a, in)
			a.Close()
		}()
		got, ok, c := HTTP(b, 5*time.Second)
		if ok != want.ok || got.Host != want.host || got.Target != want.target || got.Absolute != (want.ok && strings.Contains(strings.ToLower(in), "get http://")) {
			t.Errorf("%.60q: %+v %v, want %+v", in, got, ok, want)
		}
		if all, _ := io.ReadAll(c); string(all) != in {
			t.Errorf("%.60q: read again: %.60q", in, all)
		}
	}
}
