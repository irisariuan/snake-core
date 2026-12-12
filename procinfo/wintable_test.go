package procinfo

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"testing"
)

func le(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// portField: a port the way Windows stores it, network byte order in
// the low two bytes of a DWORD.
func portField(p uint16) []byte { return []byte{byte(p >> 8), byte(p), 0, 0} }

func TestWinTCP4(t *testing.T) {
	var b []byte
	b = append(b, le(2)...)
	row := func(lip [4]byte, lp uint16, rip [4]byte, rp uint16, pid uint32) {
		b = append(b, le(5)...)
		b = append(b, lip[:]...)
		b = append(b, portField(lp)...)
		b = append(b, rip[:]...)
		b = append(b, portField(rp)...)
		b = append(b, le(pid)...)
	}
	row([4]byte{198, 18, 0, 1}, 50123, [4]byte{140, 82, 112, 3}, 443, 4242)
	row([4]byte{10, 0, 0, 5}, 50124, [4]byte{1, 1, 1, 1}, 443, 77)
	conns := parseTCP4(b)
	if len(conns) != 2 {
		t.Fatalf("rows: %d", len(conns))
	}
	pid, ok := ownerTCP(conns, netip.MustParseAddrPort("198.18.0.1:50123"), netip.MustParseAddrPort("140.82.112.3:443"))
	if !ok || pid != 4242 {
		t.Fatalf("owner: %d %v", pid, ok)
	}
	if _, ok := ownerTCP(conns, netip.MustParseAddrPort("198.18.0.1:50123"), netip.MustParseAddrPort("140.82.112.3:80")); ok {
		t.Fatal("another remote port matched")
	}
	// A count larger than the buffer must not read past it.
	if got := parseTCP4(append(le(9), make([]byte, 30)...)); len(got) != 1 {
		t.Fatalf("short buffer: %d rows", len(got))
	}
}

func TestWinTCP6(t *testing.T) {
	l := netip.MustParseAddr("fd53:6e61:6b65::1").As16()
	r := netip.MustParseAddr("2606:4700::1111").As16()
	var b []byte
	b = append(b, le(1)...)
	b = append(b, l[:]...)
	b = append(b, le(0)...)
	b = append(b, portField(40000)...)
	b = append(b, r[:]...)
	b = append(b, le(0)...)
	b = append(b, portField(443)...)
	b = append(b, le(3)...)
	b = append(b, le(900)...)
	if len(b)-4 != tcp6Row {
		t.Fatalf("row size %d", len(b)-4)
	}
	pid, ok := ownerTCP(parseTCP6(b), netip.MustParseAddrPort("[fd53:6e61:6b65::1]:40000"), netip.MustParseAddrPort("[2606:4700::1111]:443"))
	if !ok || pid != 900 {
		t.Fatalf("owner: %d %v", pid, ok)
	}
}

func TestWinUDP(t *testing.T) {
	var b []byte
	b = append(b, le(2)...)
	b = append(b, 0, 0, 0, 0)
	b = append(b, portField(5000)...)
	b = append(b, le(11)...)
	b = append(b, 198, 18, 0, 1)
	b = append(b, portField(5000)...)
	b = append(b, le(22)...)
	conns := parseUDP4(b)
	if pid, _ := ownerUDP(conns, netip.MustParseAddrPort("198.18.0.1:5000")); pid != 22 {
		t.Fatalf("exact address should win, got %d", pid)
	}
	if pid, _ := ownerUDP(conns[:1], netip.MustParseAddrPort("198.18.0.1:5000")); pid != 11 {
		t.Fatalf("wildcard socket: got %d", pid)
	}
	// A dual-stack socket bound to :: sends IPv4 too.
	var v6 []byte
	v6 = append(v6, le(1)...)
	v6 = append(v6, make([]byte, 16)...)
	v6 = append(v6, le(0)...)
	v6 = append(v6, portField(6000)...)
	v6 = append(v6, le(33)...)
	if pid, _ := ownerUDP(parseUDP6(v6), netip.MustParseAddrPort("198.18.0.1:6000")); pid != 33 {
		t.Fatalf("dual-stack socket: got %d", pid)
	}
}

func TestWinParents(t *testing.T) {
	procs := map[uint32]winProc{
		10: {parent: 4, started: 100},
		20: {parent: 10, started: 200},
		30: {parent: 20, started: 300},
		// 40's parent number was reused by a process that started later.
		40: {parent: 50, started: 400},
		50: {parent: 10, started: 500},
	}
	if got := walkParents(30, procs); !reflect.DeepEqual(got, []uint32{20, 10}) {
		t.Fatalf("parents of 30: %v", got)
	}
	if got := walkParents(40, procs); len(got) != 0 {
		t.Fatalf("a reused pid counted as parent: %v", got)
	}
}
