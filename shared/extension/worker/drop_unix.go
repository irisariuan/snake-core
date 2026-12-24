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
	closeLeft()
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
		if err := become(); err != nil {
			return err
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

// become makes this process, which is root, that of the user id that nothing
// else has.
func become() error {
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
	return nil
}

// closeLeft closes the files and sockets that came along from the program that
// started this one. Go hands none on, but a library in it may (OpenVPN's
// sockets on macOS). What Go has open itself is marked to be closed on exec,
// and what came along cannot be.
func closeLeft() {
	for _, fd := range openFiles("/proc/self/fd", "/dev/fd") {
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && flags&unix.FD_CLOEXEC == 0 {
			unix.Close(fd)
		}
	}
}

// openFiles are the files that are open beyond the standard ones, by the
// first of dirs that is there: Linux always has the first, macOS the second.
// Without any it is every number that a file can have.
func openFiles(dirs ...string) (fds []int) {
	for _, dir := range dirs {
		d, err := os.Open(dir)
		if err != nil {
			continue
		}
		names, err := d.Readdirnames(-1)
		d.Close()
		if err != nil {
			continue
		}
		for _, name := range names {
			if fd, err := strconv.Atoi(name); err == nil && fd > 2 {
				fds = append(fds, fd)
			}
		}
		return fds
	}
	last := uint64(1 << 16)
	var r unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &r) == nil {
		last = min(last, uint64(r.Cur))
	}
	for fd := 3; fd < int(last); fd++ {
		fds = append(fds, fd)
	}
	return fds
}

// lacks reports whether err says that the system does not have what a way
// needs.
func lacks(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EUSERS) // too many such spaces
}
