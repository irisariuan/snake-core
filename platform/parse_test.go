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
	// A scoped default route (flag I) listed first, as Open adds one and
	// an old one stays after a network change.
	scoped := "default 192.168.1.1 UGScIg en0\ndefault 10.0.0.1 UGScg en7\n"
	if gw, ifc := defaultRoute(scoped); gw != "10.0.0.1" || ifc != "en7" {
		t.Fatalf("a scoped route was taken as the default: %q %q", gw, ifc)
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

func TestRouteFailed(t *testing.T) {
	for _, c := range []struct {
		out            string
		failed, exists bool
	}{
		{"add net 0.0.0.0/1: gateway utun5\n", false, false},
		{"add net ::/1: gateway utun5\n", false, false},
		{"add host 203.0.113.7: gateway 192.168.1.1\n", false, false},
		{"route: writing to routing socket: File exists\nadd host 203.0.113.7: gateway 192.168.1.1: File exists\n", true, true},
		{"add net default: gateway 192.168.1.1: Network is unreachable\n", true, false},
		{"delete host 203.0.113.7: gateway 192.168.1.1: not in table\n", true, false},
		{"delete host 203.0.113.7\n", false, false},
		{"", false, false},
	} {
		f, e := routeFailed(c.out)
		if f != c.failed || e != c.exists {
			t.Errorf("%q: got failed=%v exists=%v", c.out, f, e)
		}
	}
}
