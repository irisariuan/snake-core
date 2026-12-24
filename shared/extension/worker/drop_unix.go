//go:build unix

package worker

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// nobody is the user and group id of the worker: a number that no account
// has, so that no other program runs as it. (The account "nobody" is shared.)
const nobody = 1_987_340_211

// drop gives up the rights of this process.
func drop() error {
	// The first timer opens what Go waits with (epoll, kqueue): not possible
	// any more afterwards.
	time.AfterFunc(time.Hour, func() {}).Stop()
	if os.Geteuid() == 0 {
		if err := empty(); err != nil {
			return err
		}
		if err := syscall.Chroot("."); err != nil {
			return fmt.Errorf("chroot: %w", err)
		}
		// In this order: the last takes away the right to the others.
		if err := syscall.Setgroups([]int{}); err != nil {
			return fmt.Errorf("setgroups: %w", err)
		}
		if err := syscall.Setregid(nobody, nobody); err != nil {
			return fmt.Errorf("setgid: %w", err)
		}
		if err := syscall.Setreuid(nobody, nobody); err != nil {
			return fmt.Errorf("setuid: %w", err)
		}
		if os.Getuid() != nobody || os.Geteuid() != nobody || syscall.Setuid(0) == nil {
			return errors.New("the process is still root")
		}
	}
	// No new files, none that grow, and no picture of its memory on disk.
	for _, r := range []int{unix.RLIMIT_CORE, unix.RLIMIT_FSIZE, unix.RLIMIT_NOFILE} {
		if err := unix.Setrlimit(r, &unix.Rlimit{}); err != nil {
			return fmt.Errorf("setrlimit: %w", err)
		}
	}
	return confine()
}
