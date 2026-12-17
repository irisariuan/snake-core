//go:build linux

package platform

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// pipe returns a pipe whose read end answers at once: EOF (0) when
// every write end is closed, EAGAIN while one is open.
func pipe(t *testing.T) (r, w int) {
	t.Helper()
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(p[0], true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(p[0]) })
	return p[0], p[1]
}

func writeEndOpen(t *testing.T, r int) bool {
	t.Helper()
	n, err := unix.Read(r, make([]byte, 1))
	switch {
	case errors.Is(err, unix.EAGAIN):
		return true
	case err == nil && n == 0:
		return false
	default:
		t.Fatalf("read: n=%d err=%v", n, err)
		return false
	}
}

// A descriptor that is no virtual interface fails past the point where
// the wireguard tun package has wrapped it in a file of its own: OpenFD
// still lets go of it at once, not at some later garbage collection.
func TestOpenFDFailedReleasesDescriptor(t *testing.T) {
	r, w := pipe(t)
	if !writeEndOpen(t, r) {
		t.Fatal("write end closed before OpenFD")
	}
	if _, err := OpenFD(w, nil); err == nil {
		t.Fatal("OpenFD of a pipe: no error")
	}
	if writeEndOpen(t, r) {
		t.Fatal("OpenFD failed and the descriptor still holds the interface")
	}
	// The number now holds /dev/null until the tun package's file is
	// collected; it is not an interface any more.
	var st unix.Stat_t
	if err := unix.Fstat(w, &st); err == nil && st.Mode&unix.S_IFMT == unix.S_IFIFO {
		t.Fatal("the number still holds the pipe")
	}
}
