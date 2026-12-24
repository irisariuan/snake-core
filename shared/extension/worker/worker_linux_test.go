package worker

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// tryMore tries what only Linux can refuse this way.
func tryMore(try func(string, func() error)) {
	leftOpen(try)
	try("makes a process", func() error {
		pid, _, err := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
		if err != 0 {
			return err
		}
		if pid == 0 {
			syscall.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
		}
		return nil
	})
	try("shares memory", func() error {
		_, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_ANON)
		return err
	})
	try("takes too much memory", func() error {
		_, err := unix.Mmap(-1, 0, dataLimit+(100<<20), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
		return err
	})
}
