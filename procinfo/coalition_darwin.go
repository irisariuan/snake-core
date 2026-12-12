//go:build darwin && !ios

package procinfo

import (
	"encoding/binary"
	"slices"
	"sync"
	"time"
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

// owners answers "which app is this process working for": the apps
// whose main program is in the same resource coalition. launchd puts
// the services it starts for an app (the app's XPC services, WebKit's
// networking and web content processes for Safari, the open panel
// service) into the app's coalition; the kernel exposes the coalition
// of a process but not the coalition's members, so the process list is
// read and grouped.
//
// Measured on macOS 26 (macos-26 runner, 2026-12-12): Safari and its
// WebKit.Networking, WebKit.WebContent, SearchHelper, WebPrivacy and
// SandboxBroker processes shared one coalition, as did TextEdit and
// its panel services and Terminal and its shell; in each case the
// coalition's app was also what the system's private
// responsibility_get_pid_responsible_for_pid named. Agents that run on
// their own (SafariBookmarksSyncAgent, nsurlsessiond) had coalitions of
// their own.
type ownerTable struct {
	mu   sync.Mutex
	at   time.Time
	apps map[uint64][]string // resource coalition -> main programs of apps in it
	seen map[uint64]bool     // every coalition met in the scan
}

var ownersOf ownerTable

const (
	ownerMaxAge = 5 * time.Second
	// A coalition the last scan did not meet is new: scan again, but
	// not more often than this.
	ownerMinAge = 250 * time.Millisecond
)

// lookup returns the apps pid works for. A coalition is inherited by
// the programs an app starts, so the app's own descendants are in it
// too: line is the process's own program and the ones that started it,
// and an app found there is a parent, not an owner.
func (o *ownerTable) lookup(pid int, line []string) []string {
	coal, _, ok := coalitionsOf(pid)
	// Coalition 1 is the kernel's own, the default for what no one claimed.
	if !ok || coal <= 1 {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	age := time.Since(o.at)
	if o.apps == nil || age > ownerMaxAge || (!o.seen[coal] && age > ownerMinAge) {
		o.scan()
	}
	var out []string
	for _, app := range o.apps[coal] {
		if !slices.Contains(line, app) {
			out = append(out, app)
		}
	}
	return out
}

func (o *ownerTable) scan() {
	o.apps, o.seen, o.at = map[uint64][]string{}, map[uint64]bool{}, time.Now()
	for _, pid := range allPids() {
		coal, _, ok := coalitionsOf(pid)
		if !ok {
			continue
		}
		o.seen[coal] = true
		if path := pidPath(pid); isAppMain(path) {
			if path = tidy(path); !slices.Contains(o.apps[coal], path) {
				o.apps[coal] = append(o.apps[coal], path)
			}
		}
	}
}
