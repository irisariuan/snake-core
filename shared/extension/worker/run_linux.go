package worker

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

// dataLimit is the most memory of the whole process.
const dataLimit = 1 << 30

// ways: with network, processes, mounts and names of its own, in which there
// is nothing. A kernel may be built without them (a router's), and only root
// can: then the worker has its user id and its root alone.
func ways() []func(*exec.Cmd) (started, error) {
	plain := func(*exec.Cmd) (started, error) { return started{}, nil }
	if os.Geteuid() != 0 {
		return []func(*exec.Cmd) (started, error){plain}
	}
	apart := func(cmd *exec.Cmd) (started, error) {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWNS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS | syscall.CLONE_NEWPID,
		}
		return started{}, nil
	}
	return []func(*exec.Cmd) (started, error){apart, plain}
}

// empty goes to an empty directory that is gone from the disk already.
func empty() error {
	dir, err := os.MkdirTemp("", "snake-extension-")
	if err != nil {
		return err
	}
	err = os.Chdir(dir)
	os.Remove(dir)
	return err
}

func confine() error {
	return unix.Setrlimit(unix.RLIMIT_DATA, &unix.Rlimit{Cur: dataLimit, Max: dataLimit})
}
