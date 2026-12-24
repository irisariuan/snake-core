package worker

import "golang.org/x/sys/unix"

const (
	auditArch = unix.AUDIT_ARCH_X86_64
	sysMmap   = unix.SYS_MMAP
	foreign   = 0x40000000 // where the numbers of the x32 calls begin
)

var refusedHere = []uint32{unix.SYS_FORK, unix.SYS_VFORK}
