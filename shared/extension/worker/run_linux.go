package worker

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// dataLimit and smallLimit are the most memory of the process (what it
	// shares with nobody; seccomp refuses the rest).
	dataLimit  = 1 << 30
	smallLimit = 256 << 20
	// tasks is how many threads its user can have, with those of its forks
	// where seccomp cannot refuse them.
	tasks = 256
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
	if id := os.Getuid(); id == nobody || id == other { // else it counts all that the user runs
		if err := unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: tasks, Max: tasks}); err != nil {
			return err
		}
	}
	if canFilter() {
		return filter()
	}
	// Shared memory is not in RLIMIT_DATA. Twice, as Go sets space aside that
	// it may never use.
	if size == 0 {
		return nil
	}
	all := size + 2*data
	return unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: all, Max: all})
}

// alive are the workers of this program where the kernel cannot keep one from
// starting processes: those would outlive it.
var alive struct {
	sync.Mutex
	n int
}

const endsWithin = time.Second

// watch ends what workers left behind, before the first starts and after the
// last ended. path is the program.
func watch(path string) (over func()) {
	if os.Geteuid() != 0 || canFilter() {
		return func() {}
	}
	alive.Lock()
	defer alive.Unlock()
	for end := time.Now().Add(endsWithin); alive.n > 0 && time.Now().Before(end); {
		alive.Unlock() // the one before is ending
		time.Sleep(time.Millisecond)
		alive.Lock()
	}
	if alive.n == 0 {
		runSweep(path)
	}
	alive.n++
	return func() {
		alive.Lock()
		defer alive.Unlock()
		if alive.n--; alive.n == 0 {
			runSweep(path)
		}
	}
}

func runSweep(path string) {
	for range 3 { // they could end it first
		cmd := exec.Command(path, Arg, sweeps)
		cmd.Env = []string{}
		if cmd.Run() == nil {
			return
		}
	}
}

// sweep ends every process of the workers' user. Only that user can say "all
// of mine" to the kernel, so that none slips through by starting another.
func sweep() error {
	if os.Geteuid() != 0 {
		return errors.New("not root")
	}
	if err := become(); err != nil {
		return err
	}
	if err := unix.Kill(-1, unix.SIGKILL); err != nil && err != unix.ESRCH {
		return err
	}
	return nil
}
