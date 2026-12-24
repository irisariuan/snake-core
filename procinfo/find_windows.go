//go:build windows

package procinfo

import (
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"github.com/irisariuan/snake-core/shared/config"
	"golang.org/x/sys/windows"
)

// Windows: the connection tables of the IP Helper API name the process
// that owns each TCP connection and each bound UDP socket
// (GetExtendedTcpTable with TCP_TABLE_OWNER_PID_CONNECTIONS,
// GetExtendedUdpTable with UDP_TABLE_OWNER_PID). The program's file
// comes from QueryFullProcessImageName, which needs no more than
// PROCESS_QUERY_LIMITED_INFORMATION on the process, and the programs
// that started it from a process snapshot (PROCESSENTRY32
// th32ParentProcessID).
var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	getExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	getExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPidConnections = 4 // TCP_TABLE_CLASS
	udpTableOwnerPid            = 1 // UDP_TABLE_CLASS
)

func table(proc *windows.LazyProc, family, class uintptr) []byte {
	size := uint32(64 << 10)
	for range 4 {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		if r == 0 {
			return buf
		}
		if windows.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER {
			return nil
		}
		size += 16 << 10
	}
	return nil
}

func find(network string, src, dst netip.AddrPort) (config.App, bool) {
	var pid uint32
	var ok bool
	// A program just opened the socket, so the row is there; one short
	// second look covers a table read at an unlucky moment.
	for try := 0; try < 2 && !ok; try++ {
		if try > 0 {
			time.Sleep(2 * time.Millisecond)
		}
		if network == "udp" {
			conns := parseUDP4(table(getExtendedUdpTable, windows.AF_INET, udpTableOwnerPid))
			if !src.Addr().Unmap().Is4() {
				conns = nil
			}
			conns = append(conns, parseUDP6(table(getExtendedUdpTable, windows.AF_INET6, udpTableOwnerPid))...)
			pid, ok = ownerUDP(conns, src)
		} else {
			if src.Addr().Unmap().Is4() {
				pid, ok = ownerTCP(parseTCP4(table(getExtendedTcpTable, windows.AF_INET, tcpTableOwnerPidConnections)), src, dst)
			}
			if !ok {
				pid, ok = ownerTCP(parseTCP6(table(getExtendedTcpTable, windows.AF_INET6, tcpTableOwnerPidConnections)), src, dst)
			}
		}
	}
	if !ok {
		return config.App{}, false
	}
	return Process(pid)
}

// Process describes a running process: its program file and the
// programs that started it.
func Process(pid uint32) (config.App, bool) {
	app := config.App{PID: int(pid), Fold: true}
	app.Path, _ = imagePath(pid)
	if app.Path == "" {
		// The kernel's own connections (file sharing, for one) belong
		// to pid 4, which has no program file.
		if pid != 4 {
			return app, false
		}
		app.Path = "System"
	}
	// Start times are only read for the chain above this process.
	parents := snapshot(pid)
	procs := map[uint32]winProc{}
	paths := map[uint32]string{}
	for cur, n := pid, 0; n <= maxParents; n++ {
		if _, done := procs[cur]; done {
			break
		}
		parent, known := parents[cur]
		if !known {
			break
		}
		path, started := imagePath(cur)
		procs[cur], paths[cur] = winProc{parent: parent, started: started}, path
		cur = parent
	}
	for _, p := range walkParents(pid, procs) {
		// Every ancestor's pid, also one whose program file cannot be read.
		app.ParentPIDs = append(app.ParentPIDs, int(p))
		if paths[p] != "" {
			app.Parents = append(app.Parents, paths[p])
			app.ParentSteps = append(app.ParentSteps, len(app.ParentPIDs))
		}
	}
	return app, true
}

func imagePath(pid uint32) (string, uint64) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", 0
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	var started uint64
	if windows.GetProcessTimes(h, &created, &exit, &kernel, &user) == nil {
		started = uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	}
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", started
	}
	return windows.UTF16ToString(buf[:n]), started
}

var (
	snapMu   sync.Mutex
	snapAt   time.Time
	snapData map[uint32]uint32
)

// snapshot lists every process with its parent's pid. It is kept for
// a second (a browser opens many connections at once), unless the
// process asked about started after it was taken.
func snapshot(pid uint32) map[uint32]uint32 {
	snapMu.Lock()
	defer snapMu.Unlock()
	if _, known := snapData[pid]; known && time.Since(snapAt) < time.Second {
		return snapData
	}
	out := map[uint32]uint32{}
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(h)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		out[e.ProcessID] = e.ParentProcessID
	}
	snapData, snapAt = out, time.Now()
	return out
}

// Nothing on Windows knows a connection by its process id alone.
func byPID(int) (config.App, bool) { return config.App{}, false }
