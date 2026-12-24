//go:build darwin && !ios

package procinfo

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"github.com/irisariuan/snake-core/shared/config"
	"golang.org/x/sys/unix"
)

// proc_info(2): xnu bsd/kern/syscalls.master number 336 (SYS_PROC_INFO),
// callnum PROC_INFO_CALL_PIDINFO 2 (bsd/sys/proc_info_private.h), flavor
// PROC_PIDPATHINFO 11 with a buffer of up to 4*MAXPATHLEN
// (bsd/sys/proc_info.h). libproc's proc_pidpath is a wrapper around it.
const (
	procInfoCallPidInfo = 2
	procPidPathInfo     = 11
	procPidPathMax      = 4 * 1024
	// Flavor PROC_PIDT_SHORTBSDINFO 13 fills struct proc_bsdshortinfo
	// (bsd/sys/proc_info.h): uint32 pbsi_pid at 0, uint32 pbsi_ppid at
	// 4, 64 bytes in all. It needs no privilege (bsd/kern/proc_info.c
	// proc_pidinfo: NO_CHECK_SAME_USER for this flavor).
	procPidShortBSDInfo = 13
	shortBSDInfoSize    = 64
)

func find(network string, src, dst netip.AddrPort) (config.App, bool) {
	name, tcp := "net.inet.udp.pcblist_n", false
	if network == "tcp" {
		name, tcp = "net.inet.tcp.pcblist_n", true
	}
	buf, err := unix.SysctlRaw(name)
	if err != nil {
		return config.App{}, false
	}
	o, ok := findPCB(buf, tcp, src, dst)
	if !ok {
		return config.App{}, false
	}
	// A socket opened on behalf of another process (delegated) names
	// that process as the effective one: prefer it.
	pid := o.epid
	if pid <= 0 {
		pid = o.pid
	}
	if pid <= 0 {
		return config.App{}, false
	}
	a, ok := byPID(pid)
	if !ok && pid != o.pid && o.pid > 0 {
		a, ok = byPID(o.pid)
	}
	return a, ok
}

func byPID(pid int) (config.App, bool) {
	if pid <= 0 {
		return config.App{}, false
	}
	path := pidPath(pid)
	if path == "" {
		return config.App{}, false
	}
	path = tidy(path)
	up, steps, upPIDs := parents(pid)
	return config.App{PID: pid, Path: path, Parents: up, ParentSteps: steps, ParentPIDs: upPIDs, Owners: ownersOf.lookup(pid, append([]string{path}, up...))}, true
}

// parents lists the executable paths of the programs above pid in the
// process tree, nearest first, up to but not including launchd (pid 1).
// A program started by launchd itself (an app opened from the Dock, an
// XPC service of an app) has none. steps and pids are App.ParentSteps and
// App.ParentPIDs.
func parents(pid int) (out []string, steps, pids []int) {
	seen := map[int]bool{pid: true}
	for i := 0; i < maxParents; i++ {
		pp := parentOf(pid)
		if pp <= 1 || seen[pp] {
			break
		}
		seen[pp] = true
		pids = append(pids, pp)
		if p := pidPath(pp); p != "" {
			out = append(out, tidy(p))
			steps = append(steps, len(pids))
		}
		pid = pp
	}
	return out, steps, pids
}

// parentOf returns the parent's process id, 0 when it is not known.
func parentOf(pid int) int {
	var buf [shortBSDInfoSize]byte
	_, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPidInfo, uintptr(pid), procPidShortBSDInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 || int(binary.LittleEndian.Uint32(buf[0:4])) != pid {
		return 0
	}
	return int(binary.LittleEndian.Uint32(buf[4:8]))
}

func pidPath(pid int) string {
	buf := make([]byte, procPidPathMax)
	// The call returns 0 on success, not a length: libproc's
	// proc_pidpath takes strlen of the buffer (xnu libproc.c).
	_, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPidInfo, uintptr(pid), procPidPathInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return ""
	}
	for i, c := range buf {
		if c == 0 {
			return string(buf[:i])
		}
	}
	return ""
}
