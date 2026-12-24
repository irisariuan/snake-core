//go:build !windows

package daemon

import "golang.org/x/sys/unix"

// freeSpace is how many bytes the disk of a folder has left.
func freeSpace(dir string) (uint64, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, err
	}
	return uint64(s.Bavail) * uint64(s.Bsize), nil
}
