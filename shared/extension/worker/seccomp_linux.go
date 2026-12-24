package worker

import (
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// What is refused goes beyond the rights that are gone already: it is what a
// script that took the process over could still bother the system with. The
// rest is let through, as Go and libraries begin to use other calls with time.
var refused = append([]uint32{
	unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_PTRACE,
	unix.SYS_KILL, unix.SYS_TKILL, unix.SYS_SOCKET, unix.SYS_SOCKETPAIR,
	unix.SYS_SHMGET, unix.SYS_SHMAT, unix.SYS_MSGGET, unix.SYS_SEMGET, unix.SYS_MEMFD_CREATE,
	unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN,
	unix.SYS_USERFAULTFD, unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
}, refusedHere...)

// canFilter reports whether the kernel has seccomp's filters for all threads
// (seccomp(2): it then reads the filter, which is not there). Without them, as
// on routers, a worker that a script took over can start processes, of which
// each has the limits of memory for itself, and use System V's shared memory
// if the kernel has that. What it started and made is gone when it ends
// (sweep_linux.go), but until then it can use up a router's memory.
var canFilter = sync.OnceValue(func() bool {
	_, _, err := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, 0)
	return err == unix.EFAULT
})

// filter has the kernel refuse them, for every thread.
func filter() error {
	const (
		load   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		equal  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		set    = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		more   = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		give   = unix.BPF_RET | unix.BPF_K
		number = 0 // struct seccomp_data: nr, arch, instruction_pointer, args
		arch   = 4
		args   = 16
	)
	no := func(e unix.Errno) unix.SockFilter {
		return unix.SockFilter{Code: give, K: unix.SECCOMP_RET_ERRNO | uint32(e)}
	}
	yes := unix.SockFilter{Code: give, K: unix.SECCOMP_RET_ALLOW}
	// The low half of an argument; all of these machines are little endian.
	arg := func(n uint32) unix.SockFilter { return unix.SockFilter{Code: load, K: args + 8*n} }
	p := []unix.SockFilter{
		{Code: load, K: arch},
		{Code: equal, K: auditArch, Jt: 1},
		no(unix.EPERM),
		{Code: load, K: number},
	}
	if foreign != 0 {
		p = append(p, unix.SockFilter{Code: more, K: foreign, Jf: 1}, no(unix.EPERM))
	}
	for _, nr := range refused {
		p = append(p, unix.SockFilter{Code: equal, K: nr, Jf: 1}, no(unix.EPERM))
	}
	p = append(p,
		// Its flags are out of sight. Without it the older call is used.
		unix.SockFilter{Code: equal, K: unix.SYS_CLONE3, Jf: 1}, no(unix.ENOSYS),
		// Threads, but no processes.
		unix.SockFilter{Code: equal, K: unix.SYS_CLONE, Jf: 4},
		arg(0),
		unix.SockFilter{Code: set, K: unix.CLONE_THREAD, Jf: 1},
		yes,
		no(unix.EPERM),
		// Memory that RLIMIT_DATA does not count.
		unix.SockFilter{Code: equal, K: sysMmap, Jf: 3},
		arg(3),
		unix.SockFilter{Code: set, K: unix.MAP_SHARED | unix.MAP_GROWSDOWN, Jf: 1},
		no(unix.EPERM),
		yes,
	)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(p)), Filter: &p[0]}
	// The flag gives every thread the filter, or says which one did not get it.
	thread, _, err := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(p)
	switch {
	case err != 0:
		return fmt.Errorf("seccomp: %w", err)
	case thread != 0:
		return fmt.Errorf("seccomp: thread %d did not take the filter", thread)
	}
	return nil
}
