package engine

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
)

// plainWeb has all sites answer http:// with the way and the name that they
// were asked by.
func plainWeb(t *testing.T, r *rig) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		fmt.Fprint(w, req.Header.Get("X-Via"), " ", req.Host, req.URL.Path)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	r.w.hold = func(via, _ string, dst netip.AddrPort) net.Conn {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			panic(err)
		}
		return &viaConn{Conn: c, head: "X-Via: " + via + "\r\n"}
	}
}

// viaConn puts a header into the first request.
type viaConn struct {
	net.Conn
	head string
}

func (c *viaConn) Write(b []byte) (int, error) {
	first, rest, ok := strings.Cut(string(b), "\r\n")
	if c.head == "" || !ok {
		return c.Conn.Write(b)
	}
	_, err := io.WriteString(c.Conn, first+"\r\n"+c.head+rest)
	c.head = ""
	return len(b), err
}

func (r *rig) plain(t *testing.T, dst, host, path string, pause time.Duration) string {
	t.Helper()
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(dst))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	time.Sleep(pause)
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host)
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := strings.Cut(string(b), "\r\n\r\n")
	return body
}

func TestPlainRedirect(t *testing.T) {
	r := redirectRig(t, kill, "redirect:old.example;to:new.example")
	plainWeb(t, r)
	m := &mitm.Proxy{Path: filepath.Join(t.TempDir(), "ca.pem")}
	set := func(on bool, lines ...string) {
		t.Helper()
		if err := m.Configure(config.MITM{On: on}, map[int]config.Intercept{1: {Lines: lines}, config.Led(1): {Lines: append(lines, "old.example")}}); err != nil {
			t.Fatal(err)
		}
	}
	set(true)
	r.e.SetMITM(m)
	r.lookup(t, "old.example")
	const at = "192.0.2.80:80"
	since := newest(r.e)
	if got := r.plain(t, at, "old.example", "/a", 0); got != "tokyo new.example/a" {
		t.Errorf("%q", got)
	}
	if rec := last(t, r.e, since, at); !rec.Intercepted || rec.Via != "tokyo" || rec.Verdict.Redirect != "new.example" {
		t.Errorf("%+v", rec)
	}
	// A browser may open a connection before it needs it.
	if got := r.plain(t, at, "old.example", "/", 300*time.Millisecond); got != "tokyo new.example/" {
		t.Errorf("late: %q", got)
	}
	// The new site itself, at the same address, is not touched.
	r.lookup(t, "new.example")
	if got := r.plain(t, at, "new.example", "/", 0); !strings.HasSuffix(got, " new.example/") {
		t.Errorf("new: %q", got)
	}
	if got := r.plain(t, at, "old.example", "/", 0); got != "tokyo new.example/" {
		t.Errorf("after that: %q", got)
	}
	set(true, "!old.example")
	if got := r.plain(t, at, "old.example", "/", 0); got != "tokyo old.example/" {
		t.Errorf("left out: %q", got)
	}
	set(false)
	if got := r.plain(t, at, "old.example", "/", 0); got != "tokyo old.example/" {
		t.Errorf("off: %q", got)
	}
}

func TestPlainRewrite(t *testing.T) {
	r, m := mitmRig(t, "rewrite:video.example/v1;to:/v2")
	plainWeb(t, r)
	r.lookup(t, "video.example")
	at := strings.TrimSuffix(secure, "443") + "80"
	if got := r.plain(t, at, "video.example", "/v1/x", 0); got != "tokyo video.example/v2/x" {
		t.Errorf("%q", got)
	}
	if err := m.Configure(everywhere{On: true, Sites: []string{"rewrite:video.example/v1;to:plain.example/v2"}}.with(nil)); err != nil {
		t.Fatal(err)
	}
	// The other site is asked with TLS.
	if got := r.plain(t, at, "video.example", "/v1/x", 0); got != "tokyo" {
		t.Errorf("elsewhere: %q", got)
	}
	// Devices that this one serves have their connections left alone.
	if r.e.reads(config.App{Device: "phone"}) {
		t.Error("read")
	}
}

// The site is the one that the request says, whatever was looked up last at
// its address.
func TestPlainSharedAddress(t *testing.T) {
	r, _ := mitmRig(t, "rewrite:video.example/v1;to:/v2")
	plainWeb(t, r)
	r.lookup(t, "video.example")
	r.e.names.add(netip.MustParseAddrPort(secure).Addr(), []string{"netflix.com"}, time.Hour)
	at := strings.TrimSuffix(secure, "443") + "80"
	if got := r.plain(t, at, "video.example", "/v1/x", 0); got != "tokyo video.example/v2/x" {
		t.Errorf("%q", got)
	}
	if got := r.plain(t, at, "netflix.com", "/v1/x", 0); got != "tokyo netflix.com/v1/x" {
		t.Errorf("%q", got)
	}
	// As a proxy is asked: left as it is.
	if got := r.plain(t, at, "video.example", "http://video.example/v1/x", 0); got != "tokyo video.example/v1/x" {
		t.Errorf("%q", got)
	}
}

// What is no HTTP goes on at once, and so does what the site says or its end.
func TestPlainOther(t *testing.T) {
	r, _ := mitmRig(t, "video.example")
	r.lookup(t, "video.example")
	at := netip.MustParseAddrPort(strings.TrimSuffix(secure, "443") + "80")
	for _, first := range []string{"", "\x00\x01hello", "NICK snake\r\n"} {
		r.w.hold = func(string, string, netip.AddrPort) net.Conn {
			c, far := net.Pipe()
			go func() {
				defer far.Close()
				if first == "" {
					io.WriteString(far, "220 hello")
					return
				}
				b := make([]byte, 50)
				n, _ := far.Read(b)
				far.Write(b[:n])
			}()
			return c
		}
		c, err := r.tnet.DialTCPAddrPort(at)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, first)
		want := first
		if first == "" {
			want = "220 hello"
		}
		if b, err := io.ReadAll(c); err != nil || string(b) != want {
			t.Errorf("%q: %q %v", first, b, err)
		}
		c.Close()
	}
}

// A connection that went by the name of the site that a rule leads to is led
// as well, and ends with the rule.
func TestPlainLedByOther(t *testing.T) {
	r := redirectRig(t, kill, "redirect:old.example;to:new.example", "new.example")
	plainWeb(t, r)
	m := &mitm.Proxy{Path: filepath.Join(t.TempDir(), "ca.pem")}
	lines := config.Intercept{Lines: []string{"old.example"}}
	if err := m.Configure(config.MITM{On: true}, map[int]config.Intercept{1: lines, config.Led(1): lines}); err != nil {
		t.Fatal(err)
	}
	r.e.SetMITM(m)
	r.lookup(t, "old.example")
	r.lookup(t, "new.example")
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort("192.0.2.80:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(c, "GET /a HTTP/1.1\r\nHost: old.example\r\n\r\n")
	in := bufio.NewReader(c)
	res, err := http.ReadResponse(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(res.Body); string(b) != "tokyo new.example/a" {
		t.Errorf("%q", b)
	}
	conf := config.Default()
	conf.Policies = []config.Policy{{ID: 1, Name: "moved", Enabled: true, KillSwitch: config.Ptr(true), Tunnels: []string{"tokyo"}, Domains: []string{"new.example"}}}
	r.e.Set(decide.New(conf, nil), r.e.tunnels)
	if _, err := in.ReadByte(); err == nil || timedOut(err) {
		t.Errorf("it goes on: %v", err)
	}
}
