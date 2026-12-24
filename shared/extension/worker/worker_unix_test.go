//go:build unix

package worker

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/extension"
	"golang.org/x/sys/unix"
)

// allowed: nothing. Without root too, as the limits (and the sandbox of macOS)
// hold for anyone.
func allowed(string) bool { return false }

// leak has a socket open that a worker inherits, as a library in the program
// may.
func leak(t *testing.T) (end func()) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	return func() { unix.Close(fds[0]); unix.Close(fds[1]) }
}

func leftOpen(try func(string, func() error)) {
	for fd := 3; fd < 100; fd++ {
		try(fmt.Sprintf("has %d open", fd), func() error {
			flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
			if err == nil && flags&unix.FD_CLOEXEC != 0 {
				return errors.New("Go's own")
			}
			return err
		})
	}
}

// The time of day in a script is that of the device, though the worker cannot
// read its time zone any more.
func TestTimeZone(t *testing.T) {
	if _, err := time.LoadLocation("Asia/Tokyo"); err != nil {
		t.Skip(err)
	}
	t.Setenv("TZ", "Asia/Tokyo")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var log locked
	h := extension.NewHost(New(self, false, &log), extension.Computer, nil)
	defer h.Close()
	h.Set([]extension.Source{{Name: "a", Allowed: true, Code: `function connection(c) { return "z" + new Date().getTimezoneOffset() }`}})
	var v extension.Verdict
	for range 20 {
		if v, err = h.Connection("a", extension.Connection{}); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || !strings.HasPrefix(v.Word, "z-540") {
		t.Errorf("%+v %v\n%s", v, err, log.String())
	}
}
