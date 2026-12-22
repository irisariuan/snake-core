//go:build linux

package platform

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Local tells whether a source address is this computer's. Another one's
// packets are in the capture only because the system forwards
// (ip_forward, as Docker sets it) and somebody uses this computer as
// their router: the capture's rule takes every packet without the mark,
// forwarded ones too. Containers' and virtual machines' come with this
// computer's address (NAT); without it no answer finds the way back to
// them outside gateway mode.
func (l *linux) Local(a netip.Addr) bool {
	a = a.Unmap()
	if a == Addr4.Addr() || a == Addr6.Addr() {
		return true
	}
	typ, err := routeType(a)
	return err == nil && typ == unix.RTN_LOCAL
}

// routeType asks the kernel what a is to it: RTN_LOCAL for each of this
// computer's addresses. rtnetlink(7), RTM_GETROUTE.
func routeType(a netip.Addr) (uint8, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval(int64(time.Second))
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	attr := func(b []byte, typ uint16, v []byte) []byte {
		b = binary.NativeEndian.AppendUint16(b, uint16(unix.SizeofRtAttr+len(v)))
		b = binary.NativeEndian.AppendUint16(b, typ)
		return append(b, v...) // every value here is a multiple of 4 long
	}
	rt := unix.RtMsg{Family: unix.AF_INET, Dst_len: uint8(a.BitLen())}
	if a.Is6() {
		rt.Family = unix.AF_INET6
	}
	req := make([]byte, unix.SizeofNlMsghdr, 128)
	req = append(req, (*[unix.SizeofRtMsg]byte)(unsafe.Pointer(&rt))[:]...)
	req = attr(req, unix.RTA_DST, a.AsSlice())
	req = attr(req, unix.RTA_MARK, binary.NativeEndian.AppendUint32(nil, mark))
	*(*unix.NlMsghdr)(unsafe.Pointer(&req[0])) = unix.NlMsghdr{Len: uint32(len(req)), Type: unix.RTM_GETROUTE, Flags: unix.NLM_F_REQUEST, Seq: 1}
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, err
	}
	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return 0, err
	}
	b := buf[:n]
	if len(b) < unix.SizeofNlMsghdr+4 {
		return 0, errors.New("short netlink answer")
	}
	switch binary.NativeEndian.Uint16(b[4:]) { // nlmsg_type
	case unix.NLMSG_ERROR:
		return 0, unix.Errno(-int32(binary.NativeEndian.Uint32(b[unix.SizeofNlMsghdr:])))
	case unix.RTM_NEWROUTE:
		if len(b) >= unix.SizeofNlMsghdr+unix.SizeofRtMsg {
			return b[unix.SizeofNlMsghdr+7], nil // struct rtmsg, rtm_type
		}
	}
	return 0, errors.New("unexpected netlink answer")
}
