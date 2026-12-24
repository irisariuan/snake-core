//go:build unix

package keep

import (
	"os"
	"syscall"
)

// number is the file's number on its disk.
func number(st os.FileInfo) uint64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return uint64(s.Ino)
	}
	return 0
}
