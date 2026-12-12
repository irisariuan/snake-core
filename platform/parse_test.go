package platform

import "testing"

func TestDefaultRoute(t *testing.T) {
	// Shape of `netstat -nr -f inet` on macOS: header lines, then
	// Destination Gateway Flags Netif Expire.
	out := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                utun6              USc                 utun6
default            link#25            UCSIg               utun4
default            192.168.50.1       UGScg                 en0
127                127.0.0.1          UCS                   lo0
192.168.50         link#14            UCS                   en0      !
`
	gw, ifc := defaultRoute(out)
	if gw != "192.168.50.1" || ifc != "en0" {
		t.Fatalf("got %q %q", gw, ifc)
	}
	if gw, ifc := defaultRoute("default 10.0.0.1 UGSc utun3\n"); gw != "" || ifc != "" {
		t.Fatalf("a virtual interface was taken as the real network: %q %q", gw, ifc)
	}
	if gw, ifc := defaultRoute(""); gw != "" || ifc != "" {
		t.Fatal("empty output")
	}
}

func TestParseResolvConf(t *testing.T) {
	got := parseResolvConf("# comment\nsearch lan\nnameserver 192.168.50.1\nnameserver fe80::1%en0\nnameserver 2001:db8::53\nnameserver 127.0.0.1\nnameserver bogus\n")
	if len(got) != 2 || got[0].String() != "192.168.50.1" || got[1].String() != "2001:db8::53" {
		t.Fatalf("got %v", got)
	}
}
