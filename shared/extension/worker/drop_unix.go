//go:build unix

package worker

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// nobody is the user and group id of the worker: a number that no account
// has, so that no other program runs as it. (The account "nobody" is shared.)
const nobody = 1_987_340_211

// other takes its place where the system has fewer ids (a container).
const other = 65_533

// drop gives up the rights of this process. small is for devices with little
// memory.
func drop(small bool) error {
	if err := closeLeft(); err != nil {
		return err
	}
	prepare()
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
		id := nobody
		err := syscall.Setregid(id, id)
		if errors.Is(err, syscall.EINVAL) {
			id = other
			err = syscall.Setregid(id, id)
		}
		if err != nil {
			return fmt.Errorf("setgid: %w", err)
		}
		if err := syscall.Setreuid(id, id); err != nil {
			return fmt.Errorf("setuid: %w", err)
		}
		if os.Getuid() != id || os.Geteuid() != id || os.Getgid() != id || os.Getegid() != id || syscall.Setuid(0) == nil {
			return errors.New("the process is still root")
		}
	}
	// No new files, none that grow, and no picture of its memory on disk.
	for _, r := range []int{unix.RLIMIT_CORE, unix.RLIMIT_FSIZE, unix.RLIMIT_NOFILE} {
		if err := unix.Setrlimit(r, &unix.Rlimit{}); err != nil {
			return fmt.Errorf("setrlimit: %w", err)
		}
	}
	return confine(small)
}

// closeLeft closes the files and sockets that came along from the program that
// started this one. Go hands none on, but a library in it may (OpenVPN's
// sockets on macOS). What Go has open itself is marked to be closed on exec,
// and what came along cannot be.
func closeLeft() error {
	d, err := os.Open("/dev/fd")
	if err != nil {
		return err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		fd, err := strconv.Atoi(name)
		if err != nil || fd <= 2 {
			continue
		}
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && flags&unix.FD_CLOEXEC == 0 {
			unix.Close(fd)
		}
	}
	return nil
}

// lacks reports whether err says that the system does not have what a way
// needs.
func lacks(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOSYS)
}
