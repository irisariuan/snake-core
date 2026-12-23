package sni

import (
	"io"
	"net"
	"testing"
)

func TestHTTPHost(t *testing.T) {
	for in, want := range map[string]string{
		"GET /x HTTP/1.1\r\nHost: A.Example.:80\r\nX: y\r\n\r\nbody": "a.example",
		"GET http://b.example/x HTTP/1.1\r\nHost: b.example\r\n\r\n": "b.example",
		"GET / HTTP/1.1\r\nHost: 192.0.2.1:80\r\n\r\n":               "192.0.2.1",
		"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n":              "2001:db8::1",
		"GET / HTTP/1.0\r\n\r\n":                                     "",
		"GET / HTTP/1.1\r\nHost: a b\r\n\r\n":                        "",
		"no request\r\n\r\n":                                         "",
		"\x16\x03\x01":                                               "",
	} {
		a, b := net.Pipe()
		go func() {
			io.WriteString(a, in)
			a.Close()
		}()
		got, c := HTTP(b)
		if got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
		if all, _ := io.ReadAll(c); string(all) != in {
			t.Errorf("%q: read again: %q", in, all)
		}
	}
}
