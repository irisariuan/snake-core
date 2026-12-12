package procinfo

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// build lays records out the way xnu's get_pcblist_n does: xinpgen, then
// per socket xinpcb_n, xsocket_n, two xsockbuf_n, xsockstat_n (and
// xtcpcb_n for TCP), each padded to 8 bytes, then xinpgen again.
type sock struct {
	v4, v6        bool
	local, remote netip.AddrPort
	pid, epid     int32
}

func build(tcp bool, socks []sock) []byte {
	var out []byte
	rec := func(l int, kind uint32) []byte {
		b := make([]byte, roundup8(l))
		binary.LittleEndian.PutUint32(b, uint32(l))
		binary.LittleEndian.PutUint32(b[4:], kind)
		return b
	}
	gen := make([]byte, xinpgenLen)
	binary.LittleEndian.PutUint32(gen, xinpgenLen)
	binary.LittleEndian.PutUint32(gen[4:], uint32(len(socks)))
	out = append(out, gen...)
	put := func(dst []byte, a netip.Addr) {
		if a.Is4() {
			b := a.As4()
			copy(dst[12:], b[:])
			return
		}
		b := a.As16()
		copy(dst, b[:])
	}
	for _, s := range socks {
		in := rec(inpLen, xsoInpcb)
		binary.BigEndian.PutUint16(in[inpFport:], s.remote.Port())
		binary.BigEndian.PutUint16(in[inpLport:], s.local.Port())
		if s.v4 {
			in[inpVflag] |= inpIPv4
		}
		if s.v6 {
			in[inpVflag] |= inpIPv6
		}
		if s.remote.IsValid() {
			put(in[inpFaddr:], s.remote.Addr())
		}
		put(in[inpLaddr:], s.local.Addr())
		so := rec(104, xsoSocket)
		binary.LittleEndian.PutUint32(so[soLastPid:], uint32(s.pid))
		binary.LittleEndian.PutUint32(so[soEPid:], uint32(s.epid))
		out = append(out, in...)
		out = append(out, so...)
		out = append(out, rec(32, 0x002)...) // XSO_RCVBUF
		out = append(out, rec(32, 0x004)...) // XSO_SNDBUF
		out = append(out, rec(136, 0x008)...)
		if tcp {
			out = append(out, rec(208, 0x020)...)
		}
	}
	return append(out, gen...)
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestFindPCBTCP(t *testing.T) {
	buf := build(true, []sock{
		{v4: true, local: ap("198.18.0.1:50000"), remote: ap("93.184.216.34:443"), pid: 100, epid: 100},
		{v4: true, local: ap("198.18.0.1:50001"), remote: ap("93.184.216.34:443"), pid: 200, epid: 250},
		{v6: true, local: ap("[fd00::1]:50001"), remote: ap("[2606:2800::1]:443"), pid: 300, epid: 300},
		{v4: true, local: ap("198.18.0.1:50001"), remote: ap("1.1.1.1:443"), pid: 400, epid: 400},
	})
	o, ok := findPCB(buf, true, ap("198.18.0.1:50001"), ap("93.184.216.34:443"))
	if !ok || o.pid != 200 || o.epid != 250 {
		t.Fatalf("v4: %+v %v", o, ok)
	}
	o, ok = findPCB(buf, true, ap("[fd00::1]:50001"), ap("[2606:2800::1]:443"))
	if !ok || o.pid != 300 {
		t.Fatalf("v6: %+v %v", o, ok)
	}
	// Same port, other destination: not the first socket with that port.
	o, ok = findPCB(buf, true, ap("198.18.0.1:50001"), ap("1.1.1.1:443"))
	if !ok || o.pid != 400 {
		t.Fatalf("same port: %+v %v", o, ok)
	}
	if _, ok := findPCB(buf, true, ap("198.18.0.1:50009"), ap("1.1.1.1:443")); ok {
		t.Fatal("found a socket that is not there")
	}
	// IPv4-mapped input.
	if o, ok := findPCB(buf, true, ap("[::ffff:198.18.0.1]:50000"), ap("[::ffff:93.184.216.34]:443")); !ok || o.pid != 100 {
		t.Fatalf("mapped: %+v %v", o, ok)
	}
}

func TestFindPCBUDP(t *testing.T) {
	buf := build(false, []sock{
		{v4: true, v6: true, local: ap("[::]:5353"), pid: 10, epid: 10}, // dual-stack wildcard
		{v4: true, local: ap("0.0.0.0:40000"), pid: 20, epid: 20},       // unconnected
		{v4: true, local: ap("198.18.0.1:40000"), remote: ap("8.8.8.8:53"), pid: 30, epid: 30},
	})
	if o, ok := findPCB(buf, false, ap("198.18.0.1:40000"), ap("8.8.8.8:53")); !ok || o.pid != 30 {
		t.Fatalf("exact beats wildcard: %+v %v", o, ok)
	}
	if o, ok := findPCB(buf, false, ap("198.18.0.1:5353"), ap("224.0.0.251:5353")); !ok || o.pid != 10 {
		t.Fatalf("dual-stack wildcard: %+v %v", o, ok)
	}
	if _, ok := findPCB(buf, false, ap("198.18.0.1:1"), ap("8.8.8.8:53")); ok {
		t.Fatal("found a socket that is not there")
	}
}

func TestFindPCBGarbage(t *testing.T) {
	good := build(true, []sock{{v4: true, local: ap("10.0.0.1:1"), remote: ap("10.0.0.2:2"), pid: 1, epid: 1}})
	for n := 0; n < len(good); n += 7 {
		findPCB(good[:n], true, ap("10.0.0.1:1"), ap("10.0.0.2:2")) // must not panic
	}
	bad := append([]byte(nil), good...)
	binary.LittleEndian.PutUint32(bad[24:], 0) // zero-length record
	if _, ok := findPCB(bad, true, ap("10.0.0.1:1"), ap("10.0.0.2:2")); ok {
		t.Fatal("matched in a broken list")
	}
	binary.LittleEndian.PutUint32(bad[24:], 1<<30)
	findPCB(bad, true, ap("10.0.0.1:1"), ap("10.0.0.2:2"))
}
