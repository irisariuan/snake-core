package engine

import (
	"bufio"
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

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
)

// visit asks for a page as a browser does that found the site at addr, and
// returns where it is sent.
func (r *rig) visit(t *testing.T, url, addr string) (to string, err error) {
	t.Helper()
	cl := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, _, hostport string) (net.Conn, error) {
				_, port, _ := net.SplitHostPort(hostport)
				return r.tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(net.JoinHostPort(addr, port)))
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := cl.Post(url, "text/plain", strings.NewReader("form"))
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("%s: %v", url, resp)
	}
	return resp.Header.Get("Location"), nil
}

// staysIn fails the test when anything leaves from now on.
func staysIn(t *testing.T, r *rig) {
	r.w.onDial = func() { t.Error("something went out directly") }
	r.w.onTunnel = func() { t.Error("something went into a tunnel") }
}

const sendsOn = "redirect[mode=browser]:old.example;to:new.example"

func TestSendBrowser(t *testing.T) {
	r := redirectRig(t, kill, sendsOn, "redirect[mode=browser]:203.0.113.7;to:2001:db8::7")
	staysIn(t, r)
	if a := r.lookup(t, "www.old.example"); len(a) != 1 || a[0] != "198.19.0.1" {
		t.Fatalf("addresses: %v", a)
	}
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS} {
		if a, _ := parseAnswer(r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "old.example", typ))); len(a.addrs) != 0 || len(a.chain) != 1 {
			t.Errorf("%v: %+v", typ, a)
		}
	}
	since := newest(r.e)
	for url, want := range map[string]string{
		"http://www.old.example/a%20b//c?q=1&r=%0d%0aX:": "http://new.example/a%20b//c?q=1&r=%0d%0aX:",
		"http://old.example":                             "http://new.example/",
	} {
		if to, err := r.visit(t, url, "198.19.0.1"); err != nil || to != want {
			t.Errorf("%s: %q %v, want %q", url, to, err, want)
		}
	}
	if rec := last(t, r.e, since, "198.19.0.1:80"); !rec.Sent || rec.Via != "block" || rec.Verdict.SendTo != "new.example" || !strings.HasSuffix(rec.Name, "old.example") {
		t.Errorf("record %+v", rec)
	}
	if to, err := r.visit(t, "http://203.0.113.7/x", "203.0.113.7"); err != nil || to != "http://[2001:db8::7]/x" {
		t.Errorf("address: %q %v", to, err)
	}
	// Whatever is not a web page, and sites no rule sends on.
	for _, dst := range []string{"198.19.0.1:22", "203.0.113.7:22"} {
		if got, err := r.get(t, dst); err == nil {
			t.Errorf("%s: %q", dst, got)
		}
	}
	if to, err := r.visit(t, "http://other.example/", "198.19.0.1"); err == nil {
		t.Errorf("other.example: %q", to)
	}
	in, app := net.Pipe()
	defer app.Close()
	r.e.UDPIdle = 50 * time.Millisecond
	since = newest(r.e)
	go r.e.UDP(netip.MustParseAddrPort("10.77.0.2:4000"), netip.MustParseAddrPort("198.19.0.1:443"), in)
	app.Write([]byte("quic"))
	if rec := last(t, r.e, since, "198.19.0.1:443"); rec.Via != "block" {
		t.Errorf("quic: %+v", rec)
	}
	if a := asked(r); len(a) != 0 {
		t.Errorf("asked %v", a)
	}
}

// Another site at the address the old one was known by is left alone.
func TestSendBrowserSharedAddress(t *testing.T) {
	r := redirectRig(t, nil, sendsOn)
	for _, n := range []string{"other.example", "old.example"} {
		r.e.names.add(netip.MustParseAddr("198.51.100.1"), []string{n}, time.Hour)
	}
	if to, err := r.visit(t, "http://old.example/", "198.51.100.1"); err != nil || to != "http://new.example/" {
		t.Errorf("%q %v", to, err)
	}
	since := newest(r.e)
	r.visit(t, "http://other.example/", "198.51.100.1") // the far side here speaks no HTTP
	if rec := last(t, r.e, since, "198.51.100.1:80"); rec.Via != "direct" || rec.Name != "other.example" {
		t.Errorf("record %+v", rec)
	}
	// Once the rule is gone or paused, nothing goes to the made-up address.
	staysIn(t, r)
	r.e.SetPause(Pause{On: true})
	if to, err := r.visit(t, "http://old.example/", "198.19.0.1"); err == nil {
		t.Errorf("paused: %q", to)
	}
	r.e.SetPause(Pause{})
	r.e.Set(decide.New(config.Default(), nil), nil)
	if to, err := r.visit(t, "http://old.example/", "198.19.0.1"); err == nil {
		t.Errorf("without the rule: %q", to)
	}
}

// Secure pages need the certificate, for a site of the interception list.
func TestSendBrowserSecure(t *testing.T) {
	r, m := mitmRig(t, "old.example")
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "moved", Enabled: true, Action: config.ActionDirect, Domains: []string{sendsOn, "redirect[mode=browser]:bank.example;to:new.example"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r.e.Set(decide.New(c, nil), nil)
	if to, err := r.visit(t, "https://old.example/x", "198.19.0.1"); err != nil || to != "https://new.example/x" {
		t.Errorf("%q %v", to, err)
	}
	since := newest(r.e)
	if to, err := r.visit(t, "https://bank.example/", "198.19.0.1"); err == nil {
		t.Errorf("a site not on the list: %q", to)
	}
	if rec := last(t, r.e, since, "198.19.0.1:443"); !strings.Contains(rec.Error, "not among") || rec.Sent {
		t.Errorf("record %+v", rec)
	}
	// Real ECH: the connection names the company that carries the site.
	r.e.names.add(netip.MustParseAddr("198.51.100.1"), []string{"old.example"}, time.Hour)
	staysIn(t, r)
	since = newest(r.e)
	r.visit(t, "https://carrier.example/", "198.51.100.1")
	if rec := last(t, r.e, since, "198.51.100.1:443"); rec.Via != "block" || rec.Error != errOther.Error() || rec.Name != "old.example" {
		t.Errorf("record %+v", rec)
	}
	r.e.SetPause(Pause{On: true, KeepKill: true})
	if _, err := r.e.sendTLS(config.App{}, "old.example", nil); err != errPaused {
		t.Errorf("paused: %v", err)
	}
	r.e.SetPause(Pause{})
	phone := netip.MustParseAddr("10.98.0.2")
	r.e.SetDevices(func(a netip.Addr) (string, bool) { return "phone", a == phone })
	near, far := net.Pipe()
	go tls.Client(near, &tls.Config{ServerName: "old.example"}).Handshake()
	since = newest(r.e)
	r.e.TCP(netip.AddrPortFrom(phone, 4000), netip.MustParseAddrPort("198.19.0.1:443"), func() (net.Conn, error) { return far, nil }, func() { t.Error("refused unread") })
	near.Close()
	if rec := last(t, r.e, since, "198.19.0.1:443"); rec.App.Device != "phone" || rec.Error != errNoCert.Error() {
		t.Errorf("a device: %+v", rec)
	}
	m.Configure(config.MITM{Domains: []string{"old.example"}})
	since = newest(r.e)
	r.visit(t, "https://old.example/x", "198.19.0.1")
	if rec := last(t, r.e, since, "198.19.0.1:443"); !strings.Contains(rec.Error, "is off") {
		t.Errorf("record %+v", rec)
	}
}

// Another Snake on the way, a router's say, answers for its own rules with
// the same address.
func TestSendBrowserOfAnother(t *testing.T) {
	r := redirectRig(t, nil, sendsOn, "far.example")
	r.w.dns["far.example"] = []string{"198.19.0.1"}
	if a := r.lookup(t, "far.example"); len(a) != 1 || a[0] != "198.19.0.1" {
		t.Fatalf("addresses: %v", a)
	}
	since := newest(r.e)
	r.visit(t, "http://far.example/", "198.19.0.1") // the far side here speaks no HTTP
	if rec := last(t, r.e, since, "198.19.0.1:80"); rec.Via != "tokyo" || rec.Name != "far.example" {
		t.Errorf("record %+v", rec)
	}
	staysIn(t, r)
	if to, err := r.visit(t, "http://old.example/a%2Fc", "198.19.0.1"); err != nil || to != "http://new.example/a%2Fc" {
		t.Errorf("%q %v", to, err)
	}
	if to, err := r.visit(t, "http://third.example/", "198.19.0.1"); err == nil {
		t.Errorf("third.example: %q", to)
	}
	if c, err := r.e.DialOwn(context.Background(), netip.MustParseAddrPort("8.8.8.8:53"), "old.example", 443); err == nil {
		c.Close()
		t.Error("Snake's own connection was opened")
	}
}

func TestSendURL(t *testing.T) {
	for in, want := range map[string]string{
		"/a|b%2Fc/100%":   "http://b.example/a|b%2Fc/100%",
		"//evil/\r\nX: é": "http://b.example//evil/%0D%0AX:%20%C3%A9",
	} {
		if got := sendURL("http", "b.example", in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// flow asks for the page as a browser does that Apple's network extension
// hands on, and returns the answer.
func (r *rig) flow(t *testing.T, name, dst, host string) string {
	t.Helper()
	near, far := net.Pipe()
	defer near.Close()
	near.SetDeadline(time.Now().Add(5 * time.Second))
	go r.e.Flow(config.App{}, name, netip.MustParseAddrPort(dst), func() (net.Conn, error) { return far, nil }, func() { far.Close() })
	io.WriteString(near, "GET /x HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(near), nil)
	if err != nil {
		return ""
	}
	return resp.Header.Get("Location")
}

func TestSendBrowserFlow(t *testing.T) {
	r := redirectRig(t, kill, sendsOn, "far.example")
	r.w.dns["far.example"] = []string{"198.19.0.1"}
	r.lookup(t, "far.example")
	staysIn(t, r)
	for _, name := range []string{"", "198.19.0.1", "old.example"} {
		for _, dst := range []string{"198.19.0.1:80", "198.19.0.1:443", "198.19.0.1:22"} {
			want := ""
			if strings.HasSuffix(dst, ":80") {
				want = "http://new.example/x"
			}
			if to := r.flow(t, name, dst, "old.example"); to != want {
				t.Errorf("%q %s: %q, want %q", name, dst, to, want)
			}
		}
		if to := r.flow(t, name, "198.19.0.1:80", "third.example"); to != "" {
			t.Errorf("%q: third.example: %q", name, to)
		}
	}
}

// What the same rule covers is sent on also by a name not looked up.
func TestSendBrowserSameRule(t *testing.T) {
	r := redirectRig(t, kill, sendsOn, "redirect[mode=browser]:203.0.113.7;to:new.example")
	r.e.names.add(netip.MustParseAddr("203.0.113.7"), []string{"site.example"}, time.Hour)
	r.e.names.add(netip.MustParseAddr("198.51.100.1"), []string{"www.old.example"}, time.Hour)
	staysIn(t, r)
	for url, addr := range map[string]string{"http://203.0.113.7/x": "203.0.113.7", "http://never.example/x": "203.0.113.7", "http://old.example/x": "198.51.100.1"} {
		if to, err := r.visit(t, url, addr); err != nil || to != "http://new.example/x" {
			t.Errorf("%s: %q %v", url, to, err)
		}
	}
	if to, err := r.visit(t, "http://never.example/x", "198.51.100.1"); err == nil {
		t.Errorf("never.example: %q", to)
	}
}

// A browser may still hold the address when the rule connects instead.
func TestSendBrowserThenConnect(t *testing.T) {
	r := redirectRig(t, nil, "redirect:old.example;to:new.example")
	since := newest(r.e)
	r.visit(t, "http://old.example/", "198.19.0.1") // the far side here speaks no HTTP
	if rec := last(t, r.e, since, "198.19.0.1:80"); rec.Via != "tokyo" || rec.Verdict.Redirect != "new.example" {
		t.Errorf("record %+v", rec)
	}
}
