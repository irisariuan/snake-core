//go:build darwin

package procinfo

import (
	"net/netip"
	"unsafe"

	"github.com/irisariuan/snake-core/config"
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
	path := pidPath(pid)
	if path == "" && pid != o.pid && o.pid > 0 {
		pid = o.pid
		path = pidPath(pid)
	}
	return config.App{PID: pid, Path: path}, path != ""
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
