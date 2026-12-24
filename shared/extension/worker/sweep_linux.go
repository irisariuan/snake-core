package worker

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Where the kernel has no filters (canFilter; routers), a script that took a
// worker over can start processes that outlive it. So before the first worker
// starts and after the last ended, all that runs as the workers' user is
// ended. Another program that runs workers on such a system loses its own by
// that too, and starts new ones.

// sweeper is the real user id of the process that does it. With the workers'
// id as its effective one it can end them, and they cannot touch it.
const sweeper = nobody + 1

// sweepTime is how long it may take.
const sweepTime = 5 * time.Second

var alive struct {
	sync.Mutex
	n int
	// ending is not nil while workers were told to end, and closed when the
	// last of them has.
	ending chan struct{}
	stops  int
}

// watched is a worker that is counted.
type watched struct {
	path  string
	begun sync.Once
}

// watch counts a worker that is about to start. path is the program.
func watch(path string) (*watched, error) {
	if os.Geteuid() != 0 || canFilter() {
		return nil, nil
	}
	alive.Lock()
	wait := alive.ending
	alive.Unlock()
	if wait != nil {
		select {
		case <-wait:
		case <-time.After(sweepTime):
		}
	}
	alive.Lock()
	defer alive.Unlock()
	if alive.n == 0 {
		if err := runSweep(path); err != nil {
			return nil, fmt.Errorf("what earlier processes of extensions left cannot be ended: %w", err)
		}
	}
	alive.n++
	return &watched{path: path}, nil
}

// ends is to be called before the worker is ended.
func (w *watched) ends() {
	if w == nil {
		return
	}
	w.begun.Do(func() {
		alive.Lock()
		defer alive.Unlock()
		if alive.stops++; alive.ending == nil {
			alive.ending = make(chan struct{})
		}
	})
}

// over is to be called once, when it has ended.
func (w *watched) over() {
	if w == nil {
		return
	}
	w.ends()
	alive.Lock()
	defer alive.Unlock()
	if alive.n--; alive.n == 0 {
		for range 3 { // the next start does it again, and says why not
			if runSweep(w.path) == nil {
				break
			}
		}
	}
	if alive.stops--; alive.stops == 0 {
		close(alive.ending)
		alive.ending = nil
	}
}

func runSweep(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), sweepTime)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, Arg, sweeps)
	cmd.Env = []string{}
	if raceDetector { // it waits a second at the end otherwise
		cmd.Env = append(cmd.Env, "GORACE=atexit_sleep_ms=0")
	}
	if err := startFirst(cmd); err != nil {
		return err
	}
	if err := cmd.Wait(); err != nil {
		return err
	}
	return freeShared()
}

// startFirst starts cmd with the highest priority, which it has from the
// thread that starts it: else what it is to end could leave it no time.
func startFirst(cmd *exec.Cmd) error {
	runtime.LockOSThread()
	if was, err := unix.Getpriority(unix.PRIO_PROCESS, 0); err == nil && unix.Setpriority(unix.PRIO_PROCESS, 0, -20) == nil {
		defer func() {
			// The system call gives 20 less the priority.
			if unix.Setpriority(unix.PRIO_PROCESS, 0, 20-was) == nil {
				runtime.UnlockOSThread() // else the thread ends with this goroutine
			}
		}()
	} else {
		defer runtime.UnlockOSThread()
	}
	return cmd.Start()
}

// sweep ends every process of the workers' user. Only that user can say "all
// of mine" to the kernel, so that none slips through by starting another.
func sweep() error {
	if os.Geteuid() != 0 {
		return errors.New("not root")
	}
	if err := syscall.Setgroups([]int{}); err != nil {
		return err
	}
	if err := syscall.Setresgid(sweeper, sweeper, sweeper); err != nil {
		if errors.Is(err, syscall.EINVAL) {
			return nil // few ids (other): a container, and one that others may use
		}
		return err
	}
	if err := syscall.Setresuid(sweeper, nobody, sweeper); err != nil {
		return err
	}
	if os.Getuid() != sweeper || os.Geteuid() != nobody {
		return errors.New("the process is still root")
	}
	if err := unix.Kill(-1, unix.SIGKILL); err != nil && err != unix.ESRCH {
		return err
	}
	return nil
}

// freeShared removes what the workers' user made of System V's shared memory,
// messages and semaphores, which stays when its maker ends. Until then it has
// no limit but the system's. This process is root.
func freeShared() error {
	for _, k := range []struct {
		name, id string
		call     uintptr
	}{{"shm", "shmid", unix.SYS_SHMCTL}, {"msg", "msqid", unix.SYS_MSGCTL}, {"sem", "semid", unix.SYS_SEMCTL}} {
		f, err := os.Open("/proc/sysvipc/" + k.name)
		if errors.Is(err, os.ErrNotExist) {
			continue // the kernel has none
		}
		if err != nil {
			return err
		}
		s := bufio.NewScanner(f)
		s.Scan()
		head := strings.Fields(s.Text())
		id, by := slices.Index(head, k.id), slices.Index(head, "cuid") // the owner can change, not who made it
		var ids []int
		for s.Scan() && id >= 0 && by >= 0 {
			row := strings.Fields(s.Text())
			if len(row) > max(id, by) && row[by] == strconv.Itoa(nobody) {
				if n, err := strconv.Atoi(row[id]); err == nil {
					ids = append(ids, n)
				}
			}
		}
		err = s.Err()
		f.Close()
		if err != nil {
			return err
		}
		for _, n := range ids {
			a, b, c := uintptr(n), uintptr(unix.IPC_RMID), uintptr(0)
			if k.name == "sem" { // semctl has the number of one in between
				b, c = 0, unix.IPC_RMID
			}
			if _, _, err := unix.Syscall(k.call, a, b, c); err != 0 && err != unix.EINVAL && err != unix.EIDRM {
				return fmt.Errorf("%s: %w", k.name, err)
			}
		}
	}
	return nil
}
