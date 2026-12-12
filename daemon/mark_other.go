//go:build !linux

package daemon

// markSocket: only Linux keeps sockets out of the capture with a mark.
func markSocket(fd int, mark uint32) error { return nil }
