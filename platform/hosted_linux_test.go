//go:build linux

package platform

import (
	"errors"
	"os"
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

// A descriptor that is no virtual interface is refused and closed at
// once, not at some later garbage collection.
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
}

// release, for a number some *os.File still holds: the pipe closes at
// once and the file's own close later finds /dev/null there.
func TestReleaseSwapsInDevNull(t *testing.T) {
	r, w := pipe(t)
	f := os.NewFile(uintptr(w), "held")
	release(w)
	if writeEndOpen(t, r) {
		t.Fatal("release left the pipe open")
	}
	var st unix.Stat_t
	if err := unix.Fstat(w, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
		t.Fatalf("number %d after release: err=%v mode=%o, want /dev/null", w, err, st.Mode)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("closing the held file: %v", err)
	}
}
