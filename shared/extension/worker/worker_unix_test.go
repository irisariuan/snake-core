//go:build unix

package worker

import (
	"os"
	"runtime"
)

// allowed: without root the test cannot give up what only root can (the
// sandbox of macOS works for anyone). RLIMIT_NOFILE holds in any case.
func allowed(what string) bool { return os.Geteuid() != 0 && runtime.GOOS != "darwin" && what != "reads a file" }
