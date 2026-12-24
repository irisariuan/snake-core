package engine

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/config"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
)

// fakeRig is mitmRig with these lines, where video.example's policy has a kill
// switch and gone.example does not exist.
func fakeRig(t *testing.T, lines ...string) (*rig, *mitm.Proxy) {
	t.Helper()
	r, m := mitmRig(t)
	if err := m.Configure(config.MITM{On: true, SiteRules: lines}, nil); err != nil {
		t.Fatal(err)
	}
	r.w.dnsVia = map[string][]string{}
	for _, via := range []string{"direct", "tokyo", "nyc"} {
		r.w.dnsVia[via+" gone.example"] = []string{"NXDOMAIN"}
		r.w.dnsVia[via+" failed.example"] = []string{"SERVFAIL"}
	}
	return r, m
}

// drained takes what still comes before it closes. Else the program's network
// says no to that later, maybe while the test's end takes it down.
type drained struct{ net.Conn }

func (c drained) Close() error {
	c.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = io.Copy(io.Discard, c.Conn)
	return c.Conn.Close()
}

// page asks for a page as a browser does that found the site at addr.
func (r *rig) page(t *testing.T, url, addr string) (status int, text string, err error) {
	t.Helper()
	cl := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, _, hostport string) (net.Conn, error) {
				_, port, _ := net.SplitHostPort(hostport)
				c, err := r.tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(net.JoinHostPort(addr, port)))
				if err != nil {
					return nil, err
				}
				return drained{c}, nil
			},
		},
	}
	resp, err := cl.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

// staysIn fails the test when anything leaves from now on.
func staysIn(t *testing.T, r *rig) {
	r.w.onDial = func() { t.Error("something went out directly") }
	r.w.onTunnel = func() { t.Error("something went into a tunnel") }
}

// A site that does not exist.
func TestFakeGone(t *testing.T) {
	r, m := fakeRig(t, "fake:gone.example/api;body:\"made up\"", "fake:failed.example;body:all", "other.example", "fake:nodata.example/x")
	r.e.UDPIdle = 200 * time.Millisecond // before the first lookup reads it
	for _, n := range []string{"gone.example", "failed.example"} {
		if a := r.lookup(t, n); len(a) != 1 || a[0] != "198.19.0.1" {
			t.Fatalf("%s: %v", n, a)
		}
	}
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS} {
		b := r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "gone.example", typ))
		var msg dnsmessage.Message
		if err := msg.Unpack(b); err != nil || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 0 {
			t.Errorf("%v: %+v %v", typ, msg, err)
		}
	}
	// A name that exists is left alone where the site is needed too.
	if a, err := r.tnet.LookupContextHost(context.Background(), "nodata.example"); err == nil {
		t.Errorf("nodata.example: %v", a)
	}
	// Snake's own questions get the true answer.
	if b, _ := r.e.AskOwn(context.Background(), netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "gone.example", dnsmessage.TypeA)); b != nil {
		if unknown, _ := unknownName(b); !unknown {
			t.Error("Snake's own lookup got the made-up answer")
		}
	}
	staysIn(t, r)
	since := newest(r.e)
	if _, b, err := r.page(t, "https://gone.example/api", "198.19.0.1"); err != nil || b != "made up" {
		t.Errorf("%q %v", b, err)
	}
	if rec := last(t, r.e, since, "198.19.0.1:443"); !rec.Faked || !rec.Intercepted || rec.Conn == 0 || rec.Via != "block" || rec.Name != "gone.example" || rec.Error != "" {
		t.Errorf("record %+v", rec)
	}
	if code, _, err := r.page(t, "https://gone.example/", "198.19.0.1"); err != nil || code != http.StatusBadGateway {
		t.Errorf("%d %v", code, err)
	}
	if _, b, err := r.page(t, "https://failed.example/", "198.19.0.1"); err != nil || b != "all" {
		t.Errorf("%q %v", b, err)
	}
	// What no line is for, and what is not a secure page.
	for _, u := range []string{"https://other.example/", "https://third.example/", "http://gone.example/api"} {
		if code, b, err := r.page(t, u, "198.19.0.1"); err == nil {
			t.Errorf("%s: %d %q", u, code, b)
		}
	}
	if got, err := r.get(t, "198.19.0.1:22"); err == nil {
		t.Errorf("port 22: %q", got)
	}
	in, app := net.Pipe()
	defer app.Close()
	since = newest(r.e)
	go r.e.UDP(netip.MustParseAddrPort("10.77.0.2:4000"), netip.MustParseAddrPort("198.19.0.1:443"), in)
	app.Write([]byte("quic"))
	if rec := last(t, r.e, since, "198.19.0.1:443"); rec.Via != "block" {
		t.Errorf("quic: %+v", rec)
	}
	// Paused, or without the line, there is nothing at that address.
	r.e.SetPause(Pause{On: true})
	if _, b, err := r.page(t, "https://gone.example/api", "198.19.0.1"); err == nil {
		t.Errorf("paused: %q", b)
	}
	r.e.SetPause(Pause{})
	m.Configure(config.MITM{On: true, SiteRules: []string{"gone.example"}}, nil)
	if _, b, err := r.page(t, "https://gone.example/api", "198.19.0.1"); err == nil {
		t.Errorf("without the line: %q", b)
	}
	r.w.onDial, r.w.onTunnel = nil, nil
	if a, err := r.tnet.LookupContextHost(context.Background(), "gone.example"); err == nil {
		t.Errorf("without the line: %v", a)
	}
}

// Nothing is opened to a site of which every request is answered.
func TestFakeWhole(t *testing.T) {
	r, m := fakeRig(t, "fake[status=404]:video.example;body:\"none here\"")
	r.lookup(t, "video.example")
	staysIn(t, r)
	addr, _, _ := net.SplitHostPort(secure)
	since := newest(r.e)
	if code, b, err := r.page(t, "https://video.example/x", addr); err != nil || code != 404 || b != "none here" {
		t.Errorf("%d %q %v", code, b, err)
	}
	if rec := last(t, r.e, since, secure); !rec.Faked || rec.Via != "block" || rec.Verdict.Policy != 1 {
		t.Errorf("record %+v", rec)
	}
	// A device behind this one does not know the certificate: it gets the site.
	r.w.onTunnel = nil
	phone := netip.MustParseAddr("10.98.0.2")
	r.e.SetDevices(func(a netip.Addr) (string, bool) { return "phone", a == phone })
	r.e.resolve(config.App{Device: "phone"}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "video.example", dnsmessage.TypeA))
	near, far := net.Pipe()
	defer near.Close()
	near.SetDeadline(time.Now().Add(5 * time.Second))
	go r.e.TCP(netip.AddrPortFrom(phone, 4000), netip.MustParseAddrPort(secure), func() (net.Conn, error) { return far, nil }, func() { far.Close() })
	c := tls.Client(near, &tls.Config{ServerName: "video.example", InsecureSkipVerify: true})
	if err := c.Handshake(); err != nil || strings.HasPrefix(c.ConnectionState().PeerCertificates[0].Issuer.CommonName, "Snake CA") {
		t.Errorf("a device: %v", err)
	}
	// Interception is off.
	m.Configure(config.MITM{SiteRules: []string{"fake:video.example"}}, nil)
	if ours, via := r.browse(t, secure, "video.example"); ours || via != "tokyo" {
		t.Errorf("switched off: %v %q", ours, via)
	}
}

// The site is there for what no line answers, and not needed for the rest.
func TestFakeSiteDown(t *testing.T) {
	r, _ := fakeRig(t, "fake:video.example/api;body:\"made up\"")
	r.lookup(t, "video.example")
	addr, _, _ := net.SplitHostPort(secure)
	since := newest(r.e)
	if _, b, err := r.page(t, "https://video.example/api", addr); err != nil || b != "made up" {
		t.Errorf("%q %v", b, err)
	}
	if rec := last(t, r.e, since, secure); rec.Faked || rec.Via != "tokyo" || !rec.Intercepted {
		t.Errorf("record %+v", rec)
	}
	r.w.mu.Lock()
	r.w.down = map[string]bool{"tokyo": true}
	r.w.mu.Unlock()
	r.w.onDial = func() { t.Error("something went out directly") }
	since = newest(r.e)
	if _, b, err := r.page(t, "https://video.example/api", addr); err != nil || b != "made up" {
		t.Errorf("down: %q %v", b, err)
	}
	if rec := last(t, r.e, since, secure); !rec.Faked || rec.Via != "block" {
		t.Errorf("record %+v", rec)
	}
	if code, _, err := r.page(t, "https://video.example/", addr); err != nil || code != http.StatusBadGateway {
		t.Errorf("down: %d %v", code, err)
	}
	if code, b, err := r.page(t, "https://netflix.com/", addr); err == nil {
		t.Errorf("down, another site: %d %q", code, b)
	}
}

// Another Snake on the way, a router's say, may use the same address.
func TestFakeOfAnother(t *testing.T) {
	r, _ := fakeRig(t, "fake:gone.example;body:\"made up\"")
	r.w.dns["plain.example"] = []string{"198.19.0.1"}
	if a := r.lookup(t, "plain.example"); len(a) != 1 || a[0] != "198.19.0.1" {
		t.Fatalf("addresses: %v", a)
	}
	if ours, via := r.browse(t, "198.19.0.1:443", "plain.example"); ours || via != "direct" {
		t.Errorf("%v %q", ours, via)
	}
	r.lookup(t, "gone.example")
	staysIn(t, r)
	if _, b, err := r.page(t, "https://gone.example/", "198.19.0.1"); err != nil || b != "made up" {
		t.Errorf("%q %v", b, err)
	}
}

// Rules that sent browsers to another site block it now.
func TestOldBrowserRule(t *testing.T) {
	r := redirectRig(t, nil, "redirect[mode=browser]:old.example;to:new.example")
	staysIn(t, r)
	r.e.names.add(netip.MustParseAddr("198.51.100.1"), []string{"old.example"}, time.Hour)
	since := newest(r.e)
	if got, err := r.get(t, "198.51.100.1:80"); err == nil {
		t.Errorf("%q", got)
	}
	if rec := last(t, r.e, since, "198.51.100.1:80"); rec.Via != "block" {
		t.Errorf("record %+v", rec)
	}
}

// A tunnel that is still starting is not waited for where the site is not
// needed.
func TestFakeWholeWhileTunnelStarts(t *testing.T) {
	r, _ := fakeRig(t, "fake:video.example;body:all")
	r.e.HoldTimeout = 30 * time.Second
	r.e.SetTunnels(nil)
	r.e.SetWaiting(map[string]time.Time{"tokyo": {}})
	staysIn(t, r)
	start := time.Now()
	addr, _, _ := net.SplitHostPort(secure)
	r.e.names.add(netip.MustParseAddr(addr), []string{"video.example"}, time.Hour)
	for _, a := range append(r.lookup(t, "video.example"), addr) {
		if _, b, err := r.page(t, "https://video.example/", a); err != nil || b != "all" {
			t.Errorf("%s: %q %v", a, b, err)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("after %v", d)
	}
}

// A pause also counts for a connection that says only later which site it is
// for.
func TestFakePausedBeforeHello(t *testing.T) {
	r, _ := fakeRig(t, "fake:gone.example;body:\"made up\"", "fake:video.example/api;body:\"made up\"")
	r.lookup(t, "gone.example")
	r.lookup(t, "video.example")
	addr, _, _ := net.SplitHostPort(secure)
	for _, c := range [][2]string{{"gone.example", "198.19.0.1"}, {"video.example", addr}} {
		in, err := r.tnet.DialContextTCPAddrPort(context.Background(), netip.MustParseAddrPort(net.JoinHostPort(c[1], "443")))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		r.e.SetPause(Pause{On: true})
		_ = in.SetDeadline(time.Now().Add(2 * time.Second))
		cl := &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext:     func(context.Context, string, string) (net.Conn, error) { return in, nil },
		}}
		if resp, err := cl.Get("https://" + c[0] + "/api"); err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) == "made up" {
				t.Errorf("%s was answered while paused", c[0])
			}
		}
		in.Close()
		r.e.SetPause(Pause{})
	}
}
