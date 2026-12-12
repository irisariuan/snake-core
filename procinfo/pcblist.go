// Package procinfo finds the program that owns a connection.
package procinfo

import (
	"encoding/binary"
	"net/netip"
)

// macOS: the kernel lists its TCP and UDP sockets through the sysctls
// net.inet.tcp.pcblist_n and net.inet.udp.pcblist_n (xnu
// bsd/netinet/tcp_subr.c, udp_usrreq.c, in_pcblist.c get_pcblist_n).
// The answer is a struct xinpgen, then per socket a run of records, each
// starting with its length and kind and padded to 8 bytes: xinpcb_n
// (addresses and ports), xsocket_n (owner), buffers, statistics and for
// TCP xtcpcb_n; then a closing xinpgen.
//
// The record layouts are from xnu bsd/netinet/in_pcb.h and
// bsd/sys/socketvar.h (both #pragma pack(4)); the offsets below were
// computed by compiling those definitions. Apple marks these structs
// PRIVATE: they can change between macOS versions, so the parser checks
// every length and gives up rather than guess.
const (
	xsoSocket = 0x001 // XSO_SOCKET
	xsoInpcb  = 0x010 // XSO_INPCB

	xinpgenLen = 24

	// struct xinpcb_n
	inpLen    = 104
	inpFport  = 16 // u_short, network byte order
	inpLport  = 18
	inpVflag  = 44 // INP_IPV4 0x1, INP_IPV6 0x2
	inpFaddr  = 48 // 16 bytes; IPv4 in the last 4 (struct in_addr_4in6)
	inpLaddr  = 64
	inpIPv4   = 0x1
	inpIPv6   = 0x2
	inpMinLen = inpLaddr + 16

	// struct xsocket_n
	soLastPid = 68 // pid_t so_last_pid: the process that last used the socket
	soEPid    = 72 // pid_t so_e_pid: the process it acts for, when delegated
	soMinLen  = soEPid + 4
)

// owner is what a pcblist entry says about a socket's processes.
type owner struct {
	pid  int // the process that last used the socket
	epid int // the "effective" process (differs when the socket is delegated)
}

// findPCB searches a pcblist_n answer for the socket with local address
// src and, for TCP, remote address dst. For UDP a socket bound to the
// port on the unspecified address also matches (unconnected sockets),
// but an exact local address wins.
func findPCB(buf []byte, tcp bool, src, dst netip.AddrPort) (owner, bool) {
	if len(buf) < xinpgenLen {
		return owner{}, false
	}
	first := int(binary.LittleEndian.Uint32(buf))
	if first < xinpgenLen || first > len(buf) {
		return owner{}, false
	}
	var (
		loose      owner
		haveLoose  bool
		match      int // 0 no, 1 loose, 2 exact: for the current socket
		srcA, dstA = src.Addr().Unmap(), dst.Addr().Unmap()
	)
	for p := roundup8(first); p+8 <= len(buf); {
		l := int(binary.LittleEndian.Uint32(buf[p:]))
		kind := binary.LittleEndian.Uint32(buf[p+4:])
		if l < 8 || p+l > len(buf) {
			break
		}
		if l == xinpgenLen {
			// The closing xinpgen: no record is that short (xsockbuf_n,
			// the smallest, is 32 bytes), and its second field is a
			// count, not a kind.
			break
		}
		rec := buf[p : p+l]
		switch kind {
		case xsoInpcb:
			match = 0
			if l < inpMinLen {
				break
			}
			lport := binary.BigEndian.Uint16(rec[inpLport:])
			fport := binary.BigEndian.Uint16(rec[inpFport:])
			if lport != src.Port() {
				break
			}
			laddr, lok := pcbAddr(rec[inpVflag], rec[inpLaddr:inpLaddr+16], srcA.Is4())
			faddr, fok := pcbAddr(rec[inpVflag], rec[inpFaddr:inpFaddr+16], dstA.Is4())
			if tcp {
				if lok && fok && laddr == srcA && faddr == dstA && fport == dst.Port() {
					match = 2
				}
				break
			}
			switch {
			case lok && laddr == srcA:
				match = 2
			case lok && laddr.IsUnspecified():
				match = 1
			case !lok && unspecified(rec[inpLaddr:inpLaddr+16]):
				// A dual-stack socket bound to [::]:port also carries IPv4.
				match = 1
			}
		case xsoSocket:
			if match == 0 || l < soMinLen {
				break
			}
			o := owner{
				pid:  int(int32(binary.LittleEndian.Uint32(rec[soLastPid:]))),
				epid: int(int32(binary.LittleEndian.Uint32(rec[soEPid:]))),
			}
			if match == 2 {
				return o, true
			}
			if !haveLoose {
				loose, haveLoose = o, true
			}
			match = 0
		}
		p += roundup8(l)
	}
	return loose, haveLoose
}

func roundup8(n int) int { return (n + 7) &^ 7 }

func unspecified(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// pcbAddr reads an address of the wanted family from a pcb entry.
func pcbAddr(vflag byte, b []byte, want4 bool) (netip.Addr, bool) {
	if want4 {
		if vflag&inpIPv4 == 0 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte(b[12:16])), true
	}
	if vflag&inpIPv6 == 0 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16([16]byte(b)), true
}
