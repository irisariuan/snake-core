package reach

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/extension"
)

func TestPublic(t *testing.T) {
	for a, want := range map[string]bool{
		"1.1.1.1": true, "2606:4700::1": true, "::ffff:1.1.1.1": true, "64:ff9b::101:101": true, "2002:101:101::1": true,
		"10.0.0.1": false, "192.168.50.1": false, "127.0.0.1": false, "0.0.0.0": false, "169.254.169.254": false, "100.64.0.1": false, "198.18.0.1": false,
		"255.255.255.255": false, "224.0.0.1": false, "::1": false, "::": false, "fe80::1": false, "fe80::1%en0": false, "fd00::1": false,
		"::ffff:192.168.1.1": false, "64:ff9b::c0a8:101": false, "2002:c0a8:101::1": false, "::192.168.1.1": false, "2001:db8::1": false,
	} {
		if got := Public(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("none")
	}
}

func TestReach(t *testing.T) {
	var saw *http.Request
	var body string
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		saw = r
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"})
		fmt.Fprint(w, "\uFEFFfine")
	})
	mux.HandleFunc("/to", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"})
		http.Redirect(w, r, r.URL.Query().Get("x"), 302)
	})
	mux.HandleFunc("/long", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, strings.Repeat("x", 101)) })
	mux.HandleFunc("/binary", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte{0xff, 0xfe}) })
	srv := httptest.NewTLSServer(mux) // its certificate is for example.com and *.example.com
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	var dialed []string
	dial := func(ctx context.Context, name, site string) (net.Conn, error) {
		dialed = append(dialed, name+" "+site)
		if site == "down.example.com" {
			return nil, errors.New("the tunnel is down")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	get := func(url string) (extension.Arrival, error) {
		dialed = nil
		return New(dial, roots)(t.Context(), extension.Order{Name: "a", URL: url, Method: "GET", Most: 100,
			Allowed: func(s string) bool { return strings.HasSuffix(s, "example.com") || s == "example.org" }})
	}
	a, err := get("https://example.com/ok")
	if err != nil || a.Status != 200 || *a.Body != "fine" || a.URL != "https://example.com/ok" || len(a.Headers["set-cookie"]) != 1 {
		t.Fatalf("%+v %v", a, err)
	}
	if ua := saw.Header.Get("User-Agent"); ua != "Snake" || len(saw.Header) != 3 { // and Accept-Encoding and Connection
		t.Error(saw.Header)
	}
	a, err = get("https://example.com/to?x=https://www.example.com/ok")
	if err != nil || a.URL != "https://www.example.com/ok" || fmt.Sprint(dialed) != "[a example.com a www.example.com]" {
		t.Fatalf("%+v %v %v", a, err, dialed)
	}
	if saw.Header.Get("Cookie")+saw.Header.Get("Referer") != "" {
		t.Error(saw.Header)
	}
	for url, want := range map[string]string{
		"https://other.example/ok":                             "not one of the sites",
		"https://example.com/to?x=https://other.example/ok":    "leads elsewhere: other.example is not one",
		"https://example.com/to?x=http://example.com/ok":       "leads elsewhere: only addresses with https",
		"https://example.com/to?x=https://example.com:8443/ok": "usual port",
		"https://example.com/to?x=https://127.0.0.1/ok":        "not an address",
		"https://example.com/to?x=/to?x=%2Fto%3Fx%3D%252Fto":   "",
		"https://example.org/ok":                               "certificate",
		"https://down.example.com/ok":                          "the tunnel is down",
		"https://example.com/long":                             "longer than",
		"https://example.com/binary":                           "not text",
	} {
		if a, err := get(url); want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %+v %v", url, a, err)
		}
		for _, d := range dialed {
			if strings.Contains(d, "other") || strings.Contains(d, "127") {
				t.Error("it was asked: ", d)
			}
		}
	}
	b := "sent"
	if _, err := New(dial, roots)(t.Context(), extension.Order{Name: "a", URL: "https://example.com/ok", Method: "POST", Body: &b, Most: 100,
		Headers: map[string][]string{"x-key": {"1"}, "user-agent": {"mine"}}, Allowed: func(string) bool { return true }}); err != nil || body != "sent" || saw.Header.Get("X-Key") != "1" || saw.Header.Get("User-Agent") != "mine" {
		t.Error(err, body, saw.Header)
	}
	if _, err := New(dial, nil)(t.Context(), extension.Order{URL: "https://example.com/ok", Method: "GET", Most: 100, Allowed: func(string) bool { return true }}); err == nil {
		t.Error("a certificate that nobody trusts")
	}
}
