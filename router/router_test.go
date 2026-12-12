package router_test

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
	"github.com/irisariuan/snake-core/tag"
)

var info = router.Info{Version: "v1.4.0", Flows: true, FlowSeconds: 30, Policies: []router.Policy{
	{ID: 4, Name: "Tokyo apps", Tag: 27, Tunnels: []string{"wgc1"}},
	{ID: 6, Name: "Work", Tag: 5, Tunnels: []string{"wgx2", "wgc1"}, Restricted: true},
}}

// dial is a direct dial that carries out the context's mark, as the
// platforms' DialDirect does.
func dial(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{ControlContext: func(ctx context.Context, nw, addr string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = tag.Apply(ctx, nw, addr, fd) }); err != nil {
			return err
		}
		return serr
	}}
	return d.DialContext(ctx, network, dst.String())
}

func TestHelloAndRegister(t *testing.T) {
	f, err := routertest.Start(info)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c := router.New(f.Addr(), dial)
	ctx := context.Background()
	h, err := c.Hello(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if h.Key != f.PublicKey() || len(h.Info.Policies) != 2 || h.Info.Policies[1].Name != "Work" || !h.Info.Policies[1].Restricted || !h.Info.Flows {
		t.Fatalf("hello: %+v", h)
	}
	if routertest.SeesDSCP() {
		if h.SeenDSCP != 0 {
			t.Errorf("untagged hello: the router saw DSCP %d", h.SeenDSCP)
		}
		for _, v := range []int{27, 5} {
			h, err := c.Hello(ctx, v)
			if err != nil {
				t.Fatal(err)
			}
			if h.SeenDSCP != v {
				t.Errorf("hello sent with DSCP %d: the router saw %d", v, h.SeenDSCP)
			}
		}
	}
	if err := c.Register(4, "tcp", 51234, netip.MustParseAddr("203.0.113.9")); err != nil {
		t.Fatal(err)
	}
	if err := c.Register(99, "tcp", 51234, netip.MustParseAddr("203.0.113.9")); err == nil {
		t.Error("a policy the router does not offer was accepted")
	}
	fl := f.Flows()
	if len(fl) != 1 || fl[0] != (routertest.Flow{Policy: 4, Proto: "tcp", Port: 51234, Dst: "203.0.113.9", From: "127.0.0.1"}) {
		t.Errorf("registered: %+v", fl)
	}
	if fp := router.Fingerprint(h.Key); len(fp) != 19 {
		t.Errorf("fingerprint %q", fp)
	}
}

// Something that is not a snake router, or one whose answer was changed
// on the way, is not taken for the router.
func TestHelloRejects(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	answers := []string{
		"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<html>router login</html>",
		// The fixed vector of the router's own tests, with one letter of the info changed.
		"HTTP/1.0 200 OK\r\n\r\n" + `{"info":"{\"version\":\"v1.4.0\",\"policies\":[{\"id\":4,\"name\":\"Osaka apps\",\"tag\":27,\"tunnels\":[\"wgc1\"],\"restricted\":false}],\"flows\":true,\"flow_seconds\":30}","seen_dscp":27,"key":"O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=","sig":"DQc6ClGlGR4NZXFbVxmn0zlu3RuARKrZsuybou8HrEN6NmcPJcfkSlqEkgC5Orue3diMC6kxwbsBatn8qOMjBA=="}`,
	}
	go func() {
		for _, a := range answers {
			c, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 4096)
			c.Read(buf)
			c.Write([]byte(a))
			c.Close()
		}
	}()
	c := router.New(netip.MustParseAddrPort(l.Addr().String()), dial)
	for i := range answers {
		if h, err := c.Hello(context.Background(), 0); err == nil {
			t.Errorf("answer %d was accepted: %+v", i, h)
		}
	}
}
