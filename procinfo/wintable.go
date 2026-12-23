package procinfo

import (
	"encoding/binary"
	"net/netip"
)

// The tables Windows returns from GetExtendedTcpTable and
// GetExtendedUdpTable (iphlpapi), in the forms that carry the owning
// process: a DWORD row count, then fixed-size rows. Layouts from
// Microsoft's documentation of the row structures (tcpmib.h, udpmib.h):
//
//	MIB_TCPROW_OWNER_PID   state, local addr, local port, remote addr, remote port, pid   (6 DWORDs)
//	MIB_TCP6ROW_OWNER_PID  local addr[16], local scope, local port, remote addr[16], remote scope, remote port, state, pid
//	MIB_UDPROW_OWNER_PID   local addr, local port, pid
//	MIB_UDP6ROW_OWNER_PID  local addr[16], local scope, local port, pid
//
// Ports are in network byte order in the low two bytes of their DWORD;
// IPv4 addresses are in network byte order.
const (
	tcp4Row = 24
	tcp6Row = 56
	udp4Row = 12
	udp6Row = 28
)

// winConn is one row: a connection (TCP) or a bound socket (UDP, where
// the remote side is not known).
type winConn struct {
	local, remote netip.AddrPort
	pid           uint32
}

func rows(b []byte, size int) [][]byte {
	if len(b) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(b))
	// Rows are aligned to 4 bytes, which the count already is.
	b = b[4:]
	if n > len(b)/size {
		n = len(b) / size
	}
	out := make([][]byte, n)
	for i := range out {
		out[i] = b[i*size : (i+1)*size]
	}
	return out
}

func port(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

func addr4(b []byte) netip.Addr { return netip.AddrFrom4([4]byte(b[:4])) }

func addr6(b []byte) netip.Addr { return netip.AddrFrom16([16]byte(b[:16])).Unmap() }

func parseTCP4(b []byte) []winConn {
	var out []winConn
	for _, r := range rows(b, tcp4Row) {
		out = append(out, winConn{
			local:  netip.AddrPortFrom(addr4(r[4:]), port(r[8:])),
			remote: netip.AddrPortFrom(addr4(r[12:]), port(r[16:])),
			pid:    binary.LittleEndian.Uint32(r[20:]),
		})
	}
	return out
}

func parseTCP6(b []byte) []winConn {
	var out []winConn
	for _, r := range rows(b, tcp6Row) {
		out = append(out, winConn{
			local:  netip.AddrPortFrom(addr6(r[0:]), port(r[20:])),
			remote: netip.AddrPortFrom(addr6(r[24:]), port(r[44:])),
			pid:    binary.LittleEndian.Uint32(r[52:]),
		})
	}
	return out
}

func parseUDP4(b []byte) []winConn {
	var out []winConn
	for _, r := range rows(b, udp4Row) {
		out = append(out, winConn{
			local: netip.AddrPortFrom(addr4(r[0:]), port(r[4:])),
			pid:   binary.LittleEndian.Uint32(r[8:]),
		})
	}
	return out
}

func parseUDP6(b []byte) []winConn {
	var out []winConn
	for _, r := range rows(b, udp6Row) {
		out = append(out, winConn{
			local: netip.AddrPortFrom(addr6(r[0:]), port(r[20:])),
			pid:   binary.LittleEndian.Uint32(r[24:]),
		})
	}
	return out
}

// ownerTCP finds the process of the connection from src to dst.
func ownerTCP(conns []winConn, src, dst netip.AddrPort) (uint32, bool) {
	for _, c := range conns {
		if c.local.Port() == src.Port() && c.remote.Port() == dst.Port() && c.remote.Addr() == dst.Addr().Unmap() && c.pid != 0 {
			return c.pid, true
		}
	}
	return 0, false
}

// ownerUDP finds the process whose socket is bound to src's port: the
// socket bound to src's own address first, then one bound to every
// address (0.0.0.0 or ::, which also sends IPv4 when it is dual-stack).
func ownerUDP(conns []winConn, src netip.AddrPort) (uint32, bool) {
	var any uint32
	for _, c := range conns {
		if c.local.Port() != src.Port() || c.pid == 0 {
			continue
		}
		if c.local.Addr() == src.Addr().Unmap() {
			return c.pid, true
		}
		if c.local.Addr().IsUnspecified() && any == 0 {
			any = c.pid
		}
	}
	return any, any != 0
}

// walkParents lists a process's ancestors, nearest first, from a table
// of pid -> (parent pid, start time). Windows keeps the parent's pid in
// a process even after the parent has ended and the number was given to
// a new process, so an "ancestor" that started after its child is not
// one, and the walk stops there.
func walkParents(pid uint32, procs map[uint32]winProc) []uint32 {
	var out []uint32
	seen := map[uint32]bool{pid: true}
	cur, ok := procs[pid]
	for ok && len(out) < maxParents {
		p, found := procs[cur.parent]
		if !found || cur.parent == 0 || seen[cur.parent] {
			break
		}
		if p.started != 0 && cur.started != 0 && p.started > cur.started {
			break
		}
		out = append(out, cur.parent)
		seen[cur.parent] = true
		cur = p
	}
	return out
}

type winProc struct {
	parent  uint32
	started uint64 // FILETIME, 0 when it could not be read
}
