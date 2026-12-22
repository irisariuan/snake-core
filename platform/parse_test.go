package platform

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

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

// The output of `scutil --dns` on macOS 26.7 with the helper's entry
// set (a GitHub macos-26 runner, 2026-12-16), plus an mDNS resolver.
const scutilDNS = `DNS configuration

resolver #1
  nameserver[0] : 198.18.0.2
  flags    : Supplemental, Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)
  order    : 101000

resolver #2
  search domain[0] : lan
  nameserver[0] : 192.168.64.1
  nameserver[1] : fe80::1%en0
  nameserver[2] : 2001:db8::53
  if_index : 14 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
  order    : 200000

resolver #3
  domain   : local
  options  : mdns
  nameserver[0] : 10.9.9.9
  timeout  : 5
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.64.1
  if_index : 14 (en0)
  flags    : Scoped, Request A records
`

func TestParseScutilDNS(t *testing.T) {
	skip := netip.MustParseAddr("198.18.0.2")
	got := parseScutilDNS(scutilDNS, skip)
	want := []netip.Addr{netip.MustParseAddr("192.168.64.1"), netip.MustParseAddr("2001:db8::53")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// Only the helper's entry is listed for all names: the interface's own.
	only := "DNS configuration\n\nresolver #1\n  nameserver[0] : 198.18.0.2\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 10.0.0.1\n  if_index : 14 (en0)\n"
	if got := parseScutilDNS(only, skip); !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("10.0.0.1")}) {
		t.Fatalf("scoped: got %v", got)
	}
	if got := parseScutilDNS("No DNS configuration available\n", skip); got != nil {
		t.Fatalf("none: got %v", got)
	}
}

func TestDevAndLladdrOf(t *testing.T) {
	if d := devOf("default via 192.168.1.1 dev wlp2s0 proto dhcp src 192.168.1.10 metric 600\n"); d != "wlp2s0" {
		t.Errorf("devOf: %q", d)
	}
	if m := lladdrOf("192.168.1.1 dev wlp2s0 lladdr AA:BB:cc:00:00:01 REACHABLE\n"); m != "aa:bb:cc:00:00:01" {
		t.Errorf("lladdrOf: %q", m)
	}
	if devOf("") != "" || lladdrOf("192.168.1.1 dev eth0 FAILED") != "" {
		t.Error("empty cases")
	}
}

func TestArpWindowsMAC(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	out := "\r\nInterface: 192.168.1.20 --- 0xb\r\n  Internet Address      Physical Address      Type\r\n  192.168.1.1           00-AA-00-4F-2A-9C     dynamic   \r\n"
	if m := arpWindowsMAC(out, gw); m != "00:aa:00:4f:2a:9c" {
		t.Errorf("arpWindowsMAC: %q", m)
	}
	// Another address that starts the same, and an entry with no address.
	if m := arpWindowsMAC("  192.168.1.10   00-aa-00-4f-2a-9d   dynamic\r\n  192.168.1.1   00-00-00-00-00-00   invalid\r\n", gw); m != "" {
		t.Errorf("arpWindowsMAC wrong entry: %q", m)
	}
	if m := arpWindowsMAC("No ARP Entries Found.\r\n", gw); m != "" {
		t.Errorf("arpWindowsMAC none: %q", m)
	}
}

func TestDarwinGatewayParts(t *testing.T) {
	if m := arpMAC("? (192.168.1.1) at 0:1a:2b:c:dd:ef on en0 ifscope [ethernet]\n"); m != "00:1a:2b:0c:dd:ef" {
		t.Errorf("arpMAC: %q", m)
	}
	if m := arpMAC("? (192.168.1.1) at (incomplete) on en0 ifscope [ethernet]"); m != "" {
		t.Errorf("arpMAC incomplete: %q", m)
	}
	if tok := tokenOf("No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 14156594485226577143\n"); tok != "14156594485226577143" {
		t.Errorf("tokenOf: %q", tok)
	}
	ins := []fwIn{
		{Lan: "en0", Nets: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, Own: []netip.Addr{netip.MustParseAddr("192.168.1.10")}},
		{Lan: "utun7", Nets: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}, Own: []netip.Addr{netip.MustParseAddr("10.99.0.1")}},
	}
	got := pfRules(ins, fwOthers{Self: []netip.Addr{netip.MustParseAddr("192.168.1.10")}}, "utun5", netip.MustParseAddr("198.18.0.1"))
	want := "table <snake-gw-devs0> const { 192.168.1.0/24, !192.168.1.10 }\ntable <snake-gw-nets0> const { 192.168.1.0/24 }\ntable <snake-gw-here0> const { 192.168.1.10, 224.0.0.0/4, 255.255.255.255 }\n" +
		"table <snake-gw-devs1> const { 10.99.0.0/24, !10.99.0.1 }\ntable <snake-gw-nets1> const { 10.99.0.0/24 }\ntable <snake-gw-here1> const { 10.99.0.1, 224.0.0.0/4, 255.255.255.255 }\n" +
		"block drop in quick on ! en0 inet from <snake-gw-devs0>\n" +
		"block drop in quick on en0 inet from ! <snake-gw-devs0> to ! <snake-gw-here0>\n" +
		"block drop in quick on ! utun7 inet from <snake-gw-devs1>\n" +
		"block drop in quick on utun7 inet from ! <snake-gw-devs1> to ! <snake-gw-here1>\n" +
		"block drop out quick on ! utun5 inet from <snake-gw-devs0> to ! <snake-gw-nets0>\n" +
		"pass in quick on utun5 inet to <snake-gw-devs0> no state\n" +
		"block drop in quick on ! en0 inet to <snake-gw-devs0>\n" +
		"block drop out quick on ! utun5 inet from <snake-gw-devs1> to ! <snake-gw-nets1>\n" +
		"pass in quick on utun5 inet to <snake-gw-devs1> no state\n" +
		"block drop in quick on ! utun7 inet to <snake-gw-devs1>\n" +
		"pass in quick on lo0 inet to 198.18.0.1 no state\n" +
		"block drop in quick on ! utun5 inet to 198.18.0.1\n"
	if got != want {
		t.Errorf("pfRules:\n%s\nwant\n%s", got, want)
	}
	got = pfRules(ins, fwOthers{
		Ins:  []fwOther{{If: "en7", Nets: []netip.Prefix{netip.MustParsePrefix("172.16.4.0/22")}}},
		Self: []netip.Addr{netip.MustParseAddr("172.16.5.9"), netip.MustParseAddr("192.168.1.10")},
	}, "utun5", netip.MustParseAddr("198.18.0.1"))
	tables, rules, _ := strings.Cut(want, "block")
	want = "table <snake-gw-other0> const { 172.16.4.0/22 }\n" +
		"table <snake-gw-self> const { 224.0.0.0/4, 255.255.255.255, 172.16.7.255, 172.16.5.9, 192.168.1.10 }\n" + tables +
		"pass in quick on en7 inet proto udp from <snake-gw-other0> port 67 to <snake-gw-other0> port 68 no state\n" +
		"block drop in quick on en7 inet from <snake-gw-other0> to ! <snake-gw-self>\nblock" + rules
	if got != want {
		t.Errorf("pfRules with another network:\n%s\nwant\n%s", got, want)
	}
}

func TestOwnBridge(t *testing.T) {
	for name, want := range map[string]bool{"bridge100": true, "bridge101": true, "bridge0": false, "bridge1": false, "en100": false, "bridge": false} {
		if ownBridge(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}

func TestReferences(t *testing.T) {
	out := "No ALTQ support in kernel\nALTQ related functions disabled\nTOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n4635     pfctl                        15478970101416328736     0 days 00:00:00\n812      Some App Helper              99887766554433221        1 day, 02:03:04\n"
	refs, known := references(out)
	if !known || len(refs) != 2 || refs[0] != (pfRef{Token: "15478970101416328736", PID: 4635}) || refs[1] != (pfRef{Token: "99887766554433221", PID: 812}) {
		t.Fatalf("%v %+v", known, refs)
	}
	if _, known := references("something else\n"); known {
		t.Fatal("unknown form")
	}
}

func TestOwnOf(t *testing.T) {
	p := netip.MustParsePrefix
	all := map[string][]netip.Prefix{
		"eth0":  {p("192.168.1.10/24"), p("10.5.0.1/16"), p("fe80::1/64")},
		"wlan0": {p("192.168.1.9/24")}, // on the devices' network too
		"vpn":   {p("10.8.0.2/24")},
	}
	got, at := ownOf(all, "eth0", []netip.Prefix{p("192.168.1.0/24")})
	want := []netip.Addr{netip.MustParseAddr("10.5.0.1"), netip.MustParseAddr("192.168.1.9"), netip.MustParseAddr("192.168.1.10")}
	if !reflect.DeepEqual(got, want) || at != want[2] {
		t.Fatalf("got %v at %v, want %v at %v", got, at, want, want[2])
	}
}

func TestOnlyStub(t *testing.T) {
	dir := t.TempDir()
	file := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stub := file("stub", "search lan\nnameserver 127.0.0.53\n")
	link := file("link", "nameserver fe80::1%eth0\n")
	for _, tc := range []struct {
		paths []string
		want  bool
	}{
		{[]string{stub, filepath.Join(dir, "none")}, true},
		{[]string{stub, link}, false},
		{[]string{link}, false},
		{[]string{file("real", "nameserver 127.0.0.1\nnameserver 192.0.2.1\n")}, false},
		{[]string{file("empty", "")}, false},
	} {
		if got := OnlyStub(tc.paths...); got != tc.want {
			t.Errorf("%v: %v", tc.paths, got)
		}
	}
}
