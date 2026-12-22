package platform

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
)

// PacketSource is a System that reads some forwarded devices' packets
// itself instead of having them forwarded into Device (Windows, on the
// real network's interface).
type PacketSource interface {
	// SetPackets says where they go, before the first Forward: a
	// function that does not keep the slice (capture's Stack.Inject).
	SetPackets(func([]byte))
}

// devPackets tells the devices' packets for other networks from the
// rest of what an interface receives. IPv4 only.
type devPackets struct {
	nets []netip.Prefix // the devices'
	own  []netip.Addr   // this computer's addresses, on any network
	// local are the networks this computer is on: packets for those are
	// for it, for a neighbour or for everyone there.
	local []netip.Prefix
	// mtu: a larger packet was put together by the network card.
	mtu int
}

var (
	thisNet   = netip.MustParsePrefix("0.0.0.0/8")
	loopNet   = netip.MustParsePrefix("127.0.0.0/8")
	lowestNot = netip.MustParseAddr("224.0.0.0") // multicast, reserved, broadcast
)

// newDevPackets: own are all of this computer's addresses, also those of
// interfaces that are down (gateway mode takes them all for this
// computer), up the networks it is on now.
func newDevPackets(nets []netip.Prefix, own []netip.Addr, up []netip.Prefix, mtu int) *devPackets {
	d := &devPackets{nets: nets, own: append([]netip.Addr{Addr4.Addr()}, own...), local: []netip.Prefix{thisNet, loopNet, Addr4.Masked()}, mtu: mtu}
	for _, p := range up {
		if p.Addr().Is4() && p.Bits() > 0 {
			d.local = append(d.local, p.Masked())
		}
	}
	slices.SortFunc(d.local, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	d.local = slices.Compact(d.local)
	return d
}

// take tells whether p, as received, is from a device for the capture,
// and makes its checksums whole.
func (d *devPackets) take(p []byte) bool {
	if len(p) < 20 || p[0]>>4 != 4 {
		return false
	}
	src, dst := netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
	in := func(ps []netip.Prefix, a netip.Addr) bool {
		for _, n := range ps {
			if n.Contains(a) {
				return true
			}
		}
		return false
	}
	// This computer's own traffic is most of what comes by.
	if slices.Contains(d.own, src) || !in(d.nets, src) {
		return false
	}
	if dst != DNS4 && (!dst.Less(lowestNot) || in(d.local, dst)) {
		return false
	}
	d.fix(p)
	return true
}

// fix writes the checksums where the network card or the system left
// them unfinished: in packets the card put together from several
// (receive segment coalescing: such a packet is larger than any on the
// network, or its header's checksum is not of its new length), and in
// those of a virtual machine on this computer, which hold only the sum
// of the addresses ("partial" checksums). A wrong one otherwise stays
// wrong, and the capture drops the packet.
//
// UDP datagrams put together (Windows 11 24H2, "UDP receive segment
// coalescing offload") come without a checksum and cannot be told apart
// again; Windows splits them for sockets that did not ask for them.
func (d *devPackets) fix(p []byte) {
	h := int(p[0]&15) * 4
	if h < 20 || len(p) < h || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 { // a fragment
		return
	}
	at := 0
	switch p[9] {
	case 6:
		at = h + 16
	case 17:
		at = h + 6
	default:
		return
	}
	if len(p) < at+2 {
		return
	}
	sum := binary.BigEndian.Uint16(p[at:])
	if p[9] == 17 && sum == 0 {
		return // none
	}
	pseudo := sum32(0, p[12:20]) + uint32(p[9]) + uint32(len(p)-h)
	if len(p) <= d.mtu && sum != fold(pseudo) && fold(sum32(0, p[:h])) == 0xffff {
		return
	}
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:], ^fold(sum32(0, p[:h])))
	p[at], p[at+1] = 0, 0
	sum = ^fold(sum32(pseudo, p[h:]))
	if p[9] == 17 && sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(p[at:], sum)
}

// sum32 adds b (at most 64 KiB) to s, 16 bits at a time (RFC 1071).
func sum32(s uint32, b []byte) uint32 {
	var t uint64
	for len(b) >= 4 {
		t += uint64(binary.BigEndian.Uint32(b))
		b = b[4:]
	}
	if len(b) >= 2 {
		t += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		t += uint64(b[0]) << 8
	}
	t += uint64(s)
	t = t>>32 + t&0xffffffff
	return uint32(fold(uint32(t>>16) + uint32(t&0xffff)))
}

func fold(s uint32) uint16 {
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

// ranges are the destinations take lets through, as "from-to" ranges
// with commas between (netsh's way).
func (d *devPackets) ranges() string {
	var out []string
	next := netip.MustParseAddr("0.0.0.0")
	upTo := func(first netip.Addr) { // the gap before first
		if next.Less(first) {
			out = append(out, next.String()+"-"+first.Prev().String())
		}
	}
	for _, p := range d.local {
		upTo(p.Addr())
		a := p.Addr().As4()
		last := binary.BigEndian.Uint32(a[:]) | uint32(1<<(32-p.Bits())-1)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], last)
		if l := netip.AddrFrom4(b); !l.Less(next) {
			if next = l.Next(); !next.IsValid() {
				break
			}
		}
		if p == Addr4.Masked() {
			out = append(out, DNS4.String())
		}
	}
	if next.IsValid() {
		upTo(lowestNot)
	}
	return strings.Join(out, ",")
}
