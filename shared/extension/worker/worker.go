// Package worker runs extensions (package extension) in a process of their
// own that has given up its rights: the helper is root or the system account,
// and a mistake in the JavaScript engine must not hand that to a script.
//
// The process is the program itself, started again with Arg: main calls Main
// before anything else when it sees that. It keeps its standard input and
// output, which lead to the program that started it, and nothing more:
//
//   - Linux and the router: a user id that nothing else has, no capabilities,
//     an empty directory as its root, no files, and where the kernel can, a
//     network and process space of its own with nothing in it, and a filter
//     that refuses system calls for new processes, sockets and shared memory
//   - macOS: the same user id and root, and Apple's sandbox without any rights
//   - Windows: a restricted token of low integrity without privileges, in a
//     job that allows one process
//
// If the rights cannot be taken away it does not run.
package worker

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/extension"
)

// Arg is the first argument of the program when it is started as a worker.
// The second says which limits hold.
const Arg = "extension-worker"

const (
	small = "small"
	// sweeps is the argument of a process that ends what workers left behind.
	sweeps = "sweep"
)

// Main is the worker. It returns the exit code.
func Main(args []string) int {
	if len(args) > 0 && args[0] == sweeps {
		if err := sweep(); err != nil {
			return 1
		}
		return 0
	}
	limits := extension.Computer
	if len(args) > 0 && args[0] == small {
		limits = extension.Phone
	}
	extension.Warm()
	if err := drop(limits == extension.Phone); err != nil {
		fmt.Fprintln(os.Stderr, "extensions: they do not run, as their process could not give up its rights:", err)
		return 1
	}
	if err := extension.Serve(os.Stdin, os.Stdout, limits); err != nil {
		return 1
	}
	return 0
}

// New makes an engine that starts the program at path (os.Executable) as its
// worker, with extension.Phone as the limits if phone is set (routers), else
// extension.Computer. What the worker says on its standard error goes to log. A
// worker keeps the time zone that the program had when it started.
func New(path string, phone bool, log io.Writer) *extension.Process {
	limits, args := extension.Computer, []string{Arg}
	if phone {
		limits, args = extension.Phone, append(args, small)
	}
	return extension.NewProcess(limits, func() (extension.Worker, error) { return start(path, args, log) })
}

func start(path string, args []string, log io.Writer) (w extension.Worker, err error) {
	count, err := watch(path)
	if err != nil {
		return w, err
	}
	defer func() {
		if err != nil {
			count.over()
		}
	}()
	// The first way is the strictest; a system may lack what it needs.
	for i, prepare := range ways() {
		if w, err = startAs(prepare, path, args, log, count); err == nil || !lacks(err) {
			break
		}
		if i == 0 && log != nil {
			fmt.Fprintln(log, "extensions: this system cannot keep the process of the extensions apart in every way:", err)
		}
	}
	return w, err
}

func startAs(prepare func(*exec.Cmd) (started, error), path string, args []string, log io.Writer, count *watched) (w extension.Worker, err error) {
	cmd := exec.Command(path, args...)
	cmd.Env = []string{} // it says things about the system and the user
	if zone, ok := os.LookupEnv("TZ"); ok {
		cmd.Env = append(cmd.Env, "TZ="+zone)
	}
	cmd.Stderr = &capped{w: log, left: 4 << 10}
	cmd.WaitDelay = 100 * time.Millisecond // for its last words; what it left behind may hold on to them
	s, err := prepare(cmd)
	if err != nil {
		return w, err
	}
	free := func() {
		if s.free != nil {
			s.free()
		}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		free()
		return w, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		free()
		return w, err
	}
	if err := cmd.Start(); err != nil { // closes the pipes
		free()
		return w, err
	}
	var once sync.Once
	begun := false
	kill := func() {
		once.Do(func() {
			if begun {
				count.ends()
			}
			cmd.Process.Kill()
			in.Close()
			go func() {
				cmd.Wait()
				free()
				if begun {
					count.over()
				}
			}()
		})
	}
	if s.begun != nil {
		if err := s.begun(cmd.Process.Pid); err != nil {
			kill()
			return w, err
		}
	}
	begun = true
	return extension.Worker{In: in, Out: out, Kill: kill}, nil
}

// started is what a system does around the start of a worker: begun when it
// runs and waits for its first question, free when it is over. nil: nothing.
type started struct {
	begun func(pid int) error
	free  func()
}

// capped passes on the first bytes: a script that took the worker over is not
// to fill the log.
type capped struct {
	w    io.Writer
	left int
}

func (c *capped) Write(b []byte) (int, error) {
	if n := min(len(b), c.left); n > 0 && c.w != nil {
		c.left -= n
		c.w.Write(b[:n])
	}
	return len(b), nil
}
