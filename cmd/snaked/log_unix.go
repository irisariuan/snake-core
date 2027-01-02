//go:build !windows

package main

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// capLog keeps the file f small, which the service manager opened at path for
// what this process prints; also what Go prints when it dies, so it stays the
// same file and is emptied. nil: f is not that file.
func capLog(f *os.File, path string) io.Writer {
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	if at, err := os.Lstat(path); err != nil || !os.SameFile(st, at) {
		return nil
	}
	// Else what comes after it was emptied would be written far behind its end.
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	if err != nil {
		return nil
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_SETFL, flags|unix.O_APPEND); err != nil {
		return nil
	}
	return &cappedLog{w: f, size: st.Size(), limit: logLimit, anew: func() (io.Writer, error) {
		keepOld(path, st) // as well as it goes: the disk may be full, and that is a reason to empty it
		if err := f.Truncate(0); err != nil {
			return f, err
		}
		return f, nil
	}}
}

// keepOld copies the newest logLimit of the log at path, the file like, beside it.
func keepOld(path string, like os.FileInfo) {
	from, err := os.Open(path)
	if err != nil {
		return
	}
	defer from.Close()
	st, err := from.Stat()
	if err != nil || !os.SameFile(st, like) {
		return
	}
	old := path + ".old"
	os.Remove(old)
	to, err := os.OpenFile(old, os.O_WRONLY|os.O_CREATE|os.O_EXCL, st.Mode().Perm())
	if err != nil {
		return
	}
	_, err = io.Copy(to, io.NewSectionReader(from, max(0, st.Size()-logLimit), logLimit))
	if cerr := to.Close(); err != nil || cerr != nil {
		os.Remove(old)
	}
}
