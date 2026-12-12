package router

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

// The fixed vector of the router's own tests (snake repository,
// internal/api, TestHelloWireFormat): what a real router signs must
// verify here.
func TestRouterVector(t *testing.T) {
	const body = `{"info":"{\"version\":\"v1.4.0\",\"policies\":[{\"id\":4,\"name\":\"Tokyo apps\",\"tag\":27,\"tunnels\":[\"wgc1\"],\"restricted\":false}],\"flows\":true,\"flow_seconds\":30}","seen_dscp":27,"key":"O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=","sig":"DQc6ClGlGR4NZXFbVxmn0zlu3RuARKrZsuybou8HrEN6NmcPJcfkSlqEkgC5Orue3diMC6kxwbsBatn8qOMjBA=="}`
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 4096)
		c.Read(buf)
		c.Write([]byte("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n" + body))
		c.Close()
	}()
	c := New(netip.MustParseAddrPort(l.Addr().String()), func(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, dst.String())
	})
	c.nonce = func() string { return "abababababababababababababababab" }
	h, err := c.Hello(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if h.SeenDSCP != 27 || len(h.Info.Policies) != 1 || h.Info.Policies[0].Name != "Tokyo apps" || h.Info.Policies[0].Tag != 27 || h.Info.FlowSeconds != 30 {
		t.Fatalf("%+v", h)
	}
}
