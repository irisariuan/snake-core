package worker

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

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
// it says how much memory it can share and starts a process that stays.
func old() int {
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
	pid, _, err := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
	if err != 0 {
		fmt.Println("no process: ", err)
		return 1
	}
	if pid == 0 {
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
	var log locked
	over := watch(self)
	plain := ways()[len(ways())-1]
	w, err := startAs(plain, self, []string{Arg, oldKernel}, &log, over)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 200)
	n, _ := w.Out.Read(b)
	pid, err := strconv.Atoi(strings.TrimSpace(string(b[:n])))
	if err != nil {
		rest, _ := io.ReadAll(w.Out)
		t.Fatalf("%q %s", b[:n], rest)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatal("its process is not there: ", err)
	}
	w.Kill()
	ended := func() bool {
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		return err != nil || strings.Contains(string(stat), ") Z ") // nobody may ask for it here
	}
	for deadline := time.Now().Add(5 * time.Second); !ended(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("its process is still there")
		}
	}
	for { // the sweep is over
		alive.Lock()
		n := alive.n
		alive.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
