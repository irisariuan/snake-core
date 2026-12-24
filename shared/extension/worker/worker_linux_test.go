package worker

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// tryMore tries what only Linux can refuse this way.
func tryMore(try func(string, func() error)) {
	leftOpen(try)
	try("makes a process", func() error {
		pid, _, err := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
		if err != 0 {
			return err
		}
		if pid == 0 {
			syscall.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
		}
		return nil
	})
	try("shares memory", func() error {
		_, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_ANON)
		return err
	})
	try("takes memory as a stack", func() error {
		_, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON|unix.MAP_GROWSDOWN)
		return err
	})
	try("takes too much memory", func() error {
		_, err := unix.Mmap(-1, 0, dataLimit+(100<<20), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
		return err
	})
}

// The files that came along are found with and without a list of them.
func TestOpenFiles(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gone := filepath.Join(t.TempDir(), "gone")
	for _, dirs := range [][]string{{"/proc/self/fd"}, {gone, "/proc/self/fd"}, {gone}} {
		if fds := openFiles(dirs...); !slices.Contains(fds, int(f.Fd())) || slices.Contains(fds, 1) {
			t.Errorf("%v: %v", dirs, fds)
		}
	}
}

// old is a worker on a kernel without filters, that a script has taken over:
// it says how much memory it can share and starts a process that stays, and
// sends the signal does to all it can.
func old(does string) int {
	signal, _ := strconv.Atoi(does)
	canFilter = func() bool { return false }
	if err := drop(true); err != nil {
		fmt.Print("could not drop: ", err)
		return 1
	}
	for n := 0; ; n++ {
		if _, err := unix.Mmap(-1, 0, 256<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_ANON); err != nil {
			break
		}
		if n == 10 {
			fmt.Println("shares too much memory")
			return 1
		}
	}
	if _, _, err := syscall.RawSyscall(unix.SYS_SHMGET, 0, 4096, 0o1600); err != 0 {
		fmt.Println("no segment: ", err)
		return 1
	}
	soon := unix.NsecToTimespec(int64(100 * time.Millisecond))
	pid, _, err := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
	if err != 0 {
		fmt.Println("no process: ", err)
		return 1
	}
	if pid == 0 {
		syscall.RawSyscall6(unix.SYS_PSELECT6, 0, 0, 0, 0, uintptr(unsafe.Pointer(&soon)), 0) // the number gets out first
		for signal != 0 {
			syscall.RawSyscall(unix.SYS_KILL, ^uintptr(0), uintptr(signal), 0)
		}
		for {
			syscall.RawSyscall6(unix.SYS_PSELECT6, 0, 0, 0, 0, 0, 0)
		}
	}
	fmt.Println(pid)
	var b [1]byte
	os.Stdin.Read(b[:])
	return 0
}

// What a worker started ends with it on a kernel that cannot refuse it.
func TestOldKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	real := canFilter
	canFilter = func() bool { return false }
	defer func() { canFilter = real }()
	for _, signal := range []syscall.Signal{0, syscall.SIGSTOP, syscall.SIGKILL} {
		for range 3 { // it is a race
			var log locked
			count, err := watch(self)
			if err != nil {
				t.Fatal(signal, err)
			}
			w, err := startAs(ways()[len(ways())-1], self, []string{Arg, oldKernel + strconv.Itoa(int(signal))}, &log, count)
			if err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 200)
			n, _ := w.Out.Read(b)
			pid, err := strconv.Atoi(strings.TrimSpace(string(b[:n])))
			if err != nil {
				t.Fatalf("%q %s", b[:n], log.String())
			}
			if err := syscall.Kill(pid, 0); err != nil {
				t.Fatal("its process is not there: ", err)
			}
			time.Sleep(150 * time.Millisecond)
			w.Kill()
			count, err = watch(self) // the next one waits for the end of it
			if err != nil {
				t.Fatal(signal, err)
			}
			if stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil && !strings.Contains(string(stat), ") Z ") { // nobody may ask for it here
				syscall.Kill(pid, syscall.SIGKILL)
				t.Errorf("signal %d: its process is still there", signal)
			}
			if b, err := os.ReadFile("/proc/sysvipc/shm"); err != nil || strings.Contains(string(b), " "+strconv.Itoa(nobody)+" ") {
				t.Errorf("its segment is still there: %s %v", b, err)
			}
			count.over()
		}
	}
	if alive.n != 0 || alive.stops != 0 || alive.ending != nil {
		t.Errorf("%d, %d", alive.n, alive.stops)
	}
}

// What is to be ended does not take the time from what ends it, and the
// program keeps its own priority.
func TestStartFirst(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	was, _ := unix.Getpriority(unix.PRIO_PROCESS, 0)
	cmd := exec.Command("sleep", "10")
	if err := startFirst(cmd); err != nil {
		t.Fatal(err)
	}
	got, err := unix.Getpriority(unix.PRIO_PROCESS, cmd.Process.Pid)
	cmd.Process.Kill()
	cmd.Wait()
	if err != nil || got != 40 {
		t.Errorf("priority %d %v", 20-got, err)
	}
	if now, _ := unix.Getpriority(unix.PRIO_PROCESS, 0); now != was {
		t.Errorf("left at %d, was %d", 20-now, 20-was)
	}
}
