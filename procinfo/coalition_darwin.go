//go:build darwin

package procinfo

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/unix"
)

// macOS groups processes into coalitions: launchd names the coalitions
// when it starts a job, and children inherit them (xnu
// bsd/kern/kern_exec.c posix_spawn coalition info; osfmk/kern/coalition.c).
//
// proc_info(2) callnum PROC_INFO_CALL_LISTPIDS 1 with type PROC_ALL_PIDS
// 1 lists every process id (bsd/sys/proc_info.h, proc_info_private.h;
// libproc's proc_listallpids). Flavor PROC_PIDCOALITIONINFO 20 fills
// struct proc_pidcoalitioninfo: uint64 coalition_id[2] (resource at 0,
// jetsam at 1: osfmk/mach/coalition.h) and three reserved uint64, 40
// bytes. It needs no privilege (bsd/kern/proc_info.c: NO_CHECK_SAME_USER).
const (
	procInfoCallListPids  = 1
	procAllPids           = 1
	procPidCoalitionInfo  = 20
	coalitionInfoSize     = 40
	coalitionResourceType = 0
	coalitionJetsamType   = 1
)

// Proc is one running process, for diagnosis.
type Proc struct {
	PID, PPID        int
	Resource, Jetsam uint64 // coalition ids
	Path             string
}

// coalitionsOf returns the resource and jetsam coalition of pid.
func coalitionsOf(pid int) (resource, jetsam uint64, ok bool) {
	var buf [coalitionInfoSize]byte
	_, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPidInfo, uintptr(pid), procPidCoalitionInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint64(buf[0:8]), binary.LittleEndian.Uint64(buf[8:16]), true
}

// allPids lists the ids of the running processes.
func allPids() []int {
	// The call returns the bytes written; with no buffer, the bytes
	// needed. Room for processes started in between.
	n, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallListPids, procAllPids, 0, 0, 0, 0)
	if errno != 0 || n == 0 {
		return nil
	}
	buf := make([]byte, int(n)+64*4)
	n, _, errno = unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallListPids, procAllPids, 0, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return nil
	}
	var out []int
	for i := 0; i+4 <= int(n); i += 4 {
		if pid := int(binary.LittleEndian.Uint32(buf[i:])); pid > 0 {
			out = append(out, pid)
		}
	}
	return out
}

// Table lists the running processes with their parent and coalitions.
func Table() []Proc {
	var out []Proc
	for _, pid := range allPids() {
		p := Proc{PID: pid, PPID: parentOf(pid), Path: pidPath(pid)}
		p.Resource, p.Jetsam, _ = coalitionsOf(pid)
		out = append(out, p)
	}
	return out
}
