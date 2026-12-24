package worker

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// dataLimit and smallLimit are the most memory of the process (what it
	// shares with nobody; seccomp refuses the rest).
	dataLimit  = 1 << 30
	smallLimit = 256 << 20
	// tasks is how many threads its user can have; fewTasks where the kernel
	// cannot refuse forks, each of which has the memory limits for itself.
	tasks    = 256
	fewTasks = 64
)

// size is the address space that the process began with.
var size uint64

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
func prepare() {
	os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0)
	if b, err := os.ReadFile("/proc/self/statm"); err == nil {
		pages, _, _ := strings.Cut(string(b), " ")
		n, _ := strconv.ParseUint(pages, 10, 64)
		size = n * uint64(os.Getpagesize())
	}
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

func confine(small bool) error {
	data := uint64(dataLimit)
	if small && !raceDetector { // that one needs more itself
		data = smallLimit
	}
	if err := unix.Setrlimit(unix.RLIMIT_DATA, &unix.Rlimit{Cur: data, Max: data}); err != nil {
		return err
	}
	whole := canFilter()
	if id := os.Getuid(); id == nobody || id == other { // else it counts all that the user runs
		n := uint64(tasks)
		if !whole {
			n = fewTasks
		}
		if err := unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: n, Max: n}); err != nil {
			return err
		}
	}
	// RLIMIT_DATA leaves out memory that is shared or that grows like a stack.
	// Twice, as Go sets space aside that it may never use.
	if size == 0 {
		return errors.New("the size of the process is not known")
	}
	all := size + 2*data
	if err := unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: all, Max: all}); err != nil {
		return err
	}
	if !whole {
		return nil
	}
	return filter()
}
