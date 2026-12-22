package platform

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func packet(proto byte, src, dst string, n int) []byte {
	h := 8
	if proto == 6 {
		h = 20
	}
	p := make([]byte, 20+h+n)
	for i := range p[20+h:] {
		p[20+h+i] = byte(i * 7)
	}
	p[0], p[8], p[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[20:], 1000)
	binary.BigEndian.PutUint16(p[22:], 2000)
	if proto == 6 {
		p[32] = 5 << 4
	} else {
		binary.BigEndian.PutUint16(p[24:], uint16(h+n))
	}
	return p
}

func ipSum(p []byte) {
	p[10], p[11] = 0, 0
	header.IPv4(p).SetChecksum(^header.IPv4(p).CalculateChecksum())
}

// valid checks the checksums with gVisor's own code (the capture's).
func valid(p []byte) bool {
	ip := header.IPv4(p)
	if !ip.IsChecksumValid() {
		return false
	}
	b := p[20:]
	if p[9] == 6 {
		t := header.TCP(b)
		return t.IsChecksumValid(ip.SourceAddress(), ip.DestinationAddress(), checksum.Checksum(t.Payload(), 0), uint16(len(t.Payload())))
	}
	u := header.UDP(b)
	return u.IsChecksumValid(ip.SourceAddress(), ip.DestinationAddress(), checksum.Checksum(u.Payload(), 0))
}

func testDevPackets() *devPackets {
	return newDevPackets([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		[]netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("192.168.1.11"), netip.MustParseAddr("192.168.1.12")},
		[]netip.Prefix{netip.MustParsePrefix("192.168.1.10/24"), netip.MustParsePrefix("192.168.1.11/24"), netip.MustParsePrefix("172.20.0.1/16"), netip.MustParsePrefix("172.20.3.1/24"), netip.MustParsePrefix("fe80::1/64"), Addr4}, 1500)
}

func TestDevPacketsTake(t *testing.T) {
	d := testDevPackets()
	for _, c := range []struct {
		src, dst string
		want     bool
	}{
		{"192.168.1.23", "93.184.216.34", true},
		{"192.168.1.23", "10.9.0.1", true},
		{"192.168.1.23", DNS4.String(), true},
		{"192.168.1.23", Addr4.Addr().String(), false}, // the adapter's own
		{"192.168.1.10", "93.184.216.34", false},       // this computer
		{"192.168.1.11", "93.184.216.34", false},       // this computer's other card
		{"192.168.1.12", "93.184.216.34", false},       // one that is down
		{"192.168.2.23", "93.184.216.34", false},       // from elsewhere
		{"93.184.216.34", "192.168.1.10", false},       // an answer to this computer
		{"192.168.1.23", "192.168.1.10", false},        // to this computer
		{"192.168.1.23", "192.168.1.255", false},
		{"192.168.1.23", "172.20.9.9", false}, // another network of this computer's
		{"192.168.1.23", "224.0.0.251", false},
		{"192.168.1.23", "255.255.255.255", false},
		{"192.168.1.23", "127.0.0.1", false},
		{"192.168.1.23", "0.0.0.0", false},
	} {
		if got := d.take(packet(17, c.src, c.dst, 10)); got != c.want {
			t.Errorf("%s -> %s: %v", c.src, c.dst, got)
		}
	}
	for _, p := range [][]byte{nil, {0x45}, make([]byte, 19), append([]byte{0x60}, make([]byte, 60)...)} {
		if d.take(p) {
			t.Errorf("took %x", p)
		}
	}
	// Truncated or odd headers must not go out of range.
	whole := packet(6, "192.168.1.23", "10.9.0.1", 4)
	for n := range whole {
		for _, first := range []byte{0x45, 0x4f, 0x40} {
			p := append([]byte(nil), whole[:n]...)
			if n > 0 {
				p[0] = first
			}
			d.take(p)
		}
	}
}

func TestDevPacketsChecksums(t *testing.T) {
	d := testDevPackets()
	for _, proto := range []byte{6, 17} {
		for _, n := range []int{0, 1, 2, 3, 1000, 1001, 9000, 60001} {
			// Put together by the card: whatever was there.
			p := packet(proto, "192.168.1.23", "10.9.0.1", n)
			ipSum(p)
			at := 26
			if proto == 6 {
				at = 36
			}
			binary.BigEndian.PutUint16(p[at:], 0x1234)
			d.take(p)
			if big := len(p) > 1500; valid(p) != big {
				t.Errorf("protocol %d, %d bytes: valid %v", proto, n, !big)
			}
			// The same with the header's checksum of a shorter packet.
			for _, old := range []uint16{0, binary.BigEndian.Uint16(p[10:]) + 1} {
				binary.BigEndian.PutUint16(p[10:], old)
				binary.BigEndian.PutUint16(p[at:], 0x1234)
				if d.take(p); !valid(p) {
					t.Errorf("protocol %d, %d bytes: a packet put together stayed wrong", proto, n)
				}
			}
			// Partial, of any size.
			p = packet(proto, "192.168.1.23", "10.9.0.1", n)
			ip := header.IPv4(p)
			binary.BigEndian.PutUint16(p[at:], header.PseudoHeaderChecksum(ip.TransportProtocol(), ip.SourceAddress(), ip.DestinationAddress(), uint16(len(p)-20)))
			d.take(p)
			if !valid(p) {
				t.Errorf("protocol %d, %d bytes: partial checksum not finished", proto, n)
			}
			// Whole ones stay.
			if d.take(p); !valid(p) {
				t.Errorf("protocol %d, %d bytes: a good checksum was broken", proto, n)
			}
		}
	}
	p := packet(17, "192.168.1.23", "10.9.0.1", 3000)
	if d.take(p); p[26] != 0 || p[27] != 0 {
		t.Error("a UDP packet without a checksum got one")
	}
}

func TestDevPacketsRanges(t *testing.T) {
	d := testDevPackets()
	want := "1.0.0.0-126.255.255.255,128.0.0.0-172.19.255.255,172.21.0.0-192.168.0.255,192.168.2.0-198.17.255.255,198.18.0.2,198.18.0.4-223.255.255.255"
	if got := d.ranges(); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// They say the same as take.
	for _, s := range []string{"1.0.0.0", "172.20.255.255", "172.21.0.0", "192.168.1.0", "192.168.2.0", "198.18.0.1", "198.18.0.2", "198.18.0.3", "198.18.0.4", "223.255.255.255", "224.0.0.0"} {
		a, in := netip.MustParseAddr(s), false
		for _, r := range strings.Split(d.ranges(), ",") {
			from, to, two := strings.Cut(r, "-")
			if !two {
				to = from
			}
			if !a.Less(netip.MustParseAddr(from)) && !netip.MustParseAddr(to).Less(a) {
				in = true
			}
		}
		if got := d.take(packet(17, "192.168.1.23", s, 1)); got != in {
			t.Errorf("%s: take %v, ranges %v", s, got, in)
		}
	}
}
