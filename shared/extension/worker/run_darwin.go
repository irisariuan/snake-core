package worker

import (
	"os"
	"os/exec"
)

func ways() []func(*exec.Cmd) (started, error) {
	return []func(*exec.Cmd) (started, error){func(*exec.Cmd) (started, error) { return started{}, nil }}
}

func prepare() {}

// empty goes to the directory that macOS keeps empty for this use.
func empty() error { return os.Chdir("/var/empty") }
