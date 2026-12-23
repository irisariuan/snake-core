//go:build linux

package platform

import (
	"encoding/binary"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// routedNets are the networks the main routing table names. On Linux the
// capture's rule comes before that table, so what the system's own routes
// decide elsewhere (the network's route wins over the capture's) is looked
// up here: the networks the device is on, and those of other VPNs and
// containers.
func routedNets() []netip.Prefix {
	rib, err := syscall.NetlinkRIB(unix.RTM_GETROUTE, unix.AF_UNSPEC)
	if err != nil {
		return interfaceNets()
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return interfaceNets()
	}
	var out []netip.Prefix
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
			continue
		}
		// struct rtmsg: family, dst_len, src_len, tos, table, protocol,
		// scope, type, flags. A route that refuses (blackhole and the
		// like) leads to no network.
		bits, table := int(m.Data[1]), uint32(m.Data[4])
		if bits == 0 || m.Data[7] != unix.RTN_UNICAST {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			continue
		}
		var dst netip.Addr
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.RTA_DST:
				dst, _ = netip.AddrFromSlice(a.Value)
			case unix.RTA_TABLE:
				if len(a.Value) >= 4 {
					table = binary.NativeEndian.Uint32(a.Value)
				}
			}
		}
		if p := netip.PrefixFrom(dst, bits); table == unix.RT_TABLE_MAIN && p.IsValid() {
			out = append(out, p.Masked())
		}
	}
	return out
}

// OnNetwork implements Neighbours.
func (l *linux) OnNetwork(a netip.Addr) bool { return l.nets.contains(a, routedNets) }
