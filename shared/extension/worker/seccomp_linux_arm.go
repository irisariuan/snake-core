package worker

import "golang.org/x/sys/unix"

const (
	auditArch = unix.AUDIT_ARCH_ARM
	sysMmap   = unix.SYS_MMAP2
	foreign   = 0
)

var refusedHere = []uint32{unix.SYS_FORK, unix.SYS_VFORK}
