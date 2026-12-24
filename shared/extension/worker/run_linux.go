package worker

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// dataLimit and smallLimit are the most memory of the process (what it
	// shares with nobody; seccomp refuses the rest).
	dataLimit  = 1 << 30
	smallLimit = 256 << 20
	// tasks is how many threads it can have, with those of its forks where
	// seccomp cannot refuse them.
	tasks = 256
)

// ways: with network, processes, mounts and names of its own, in which there
// is nothing. A kernel may be built without them (a router's), and only root
// can: then the worker has its user id and its root alone.
func ways() []func(*exec.Cmd) (started, error) {
	plain := func(*exec.Cmd) (started, error) { return started{}, nil }
	if os.Geteuid() != 0 {
		return []func(*exec.Cmd) (started, error){plain}
	}
	apart := func(flags uintptr) func(*exec.Cmd) (started, error) {
		return func(cmd *exec.Cmd) (started, error) {
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: flags}
			return started{}, nil
		}
	}
	return []func(*exec.Cmd) (started, error){
		apart(syscall.CLONE_NEWNET | syscall.CLONE_NEWPID | syscall.CLONE_NEWNS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS),
		apart(syscall.CLONE_NEWNET | syscall.CLONE_NEWPID),
		apart(syscall.CLONE_NEWPID),
		apart(syscall.CLONE_NEWNET),
		plain,
	}
}

// prepare has the system end this process first when memory runs out.
func prepare() { os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0) }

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

func confine(small bool) error {
	data := uint64(dataLimit)
	if small {
		data = smallLimit
	}
	if err := unix.Setrlimit(unix.RLIMIT_DATA, &unix.Rlimit{Cur: data, Max: data}); err != nil {
		return err
	}
	if err := unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: tasks, Max: tasks}); err != nil {
		return err
	}
	return filter()
}
