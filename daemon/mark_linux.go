package daemon

import "golang.org/x/sys/unix"

// markSocket sets the mark that keeps a socket out of the capture.
func markSocket(fd int, mark uint32) error {
	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark))
}
