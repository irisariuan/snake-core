package worker

import "golang.org/x/sys/unix"

const (
	auditArch = unix.AUDIT_ARCH_AARCH64
	sysMmap   = unix.SYS_MMAP
	foreign   = 0
)

var refusedHere []uint32
