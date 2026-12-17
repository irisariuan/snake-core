package capture

import (
	"errors"
	"os"
	"runtime"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// idleDev is a device that never carries packets and only records
// whether it was closed.
type idleDev struct{ closed bool }

func (d *idleDev) File() *os.File                         { return nil }
func (d *idleDev) Read([][]byte, []int, int) (int, error) { return 0, os.ErrClosed }
func (d *idleDev) Write(b [][]byte, _ int) (int, error)   { return len(b), nil }
func (d *idleDev) MTU() (int, error)                      { return 1420, nil }
func (d *idleDev) Name() (string, error)                  { return "idle", nil }
func (d *idleDev) Events() <-chan tun.Event               { return nil }
func (d *idleDev) Close() error                           { d.closed = true; return nil }
func (d *idleDev) BatchSize() int                         { return 1 }

// settle waits until the goroutine count is at most want, and returns
// the last count seen.
func settle(want int) int {
	n := runtime.NumGoroutine()
	for end := time.Now().Add(5 * time.Second); n > want && time.Now().Before(end); n = runtime.NumGoroutine() {
		time.Sleep(10 * time.Millisecond)
	}
	return n
}

// A New that fails after the gVisor stack exists must not leave the
// stack's goroutines behind, and must leave the device to the caller.
func TestNewFailureTearsDownStack(t *testing.T) {
	real := configure
	t.Cleanup(func() { configure = real })
	boom := errors.New("boom")
	cases := []struct {
		name string
		fail func(c *Stack, o Options) error
	}{
		{"before the NIC", func(*Stack, Options) error { return boom }},
		{"after the NIC", func(c *Stack, o Options) error {
			if err := real(c, o); err != nil {
				return err
			}
			return boom
		}},
	}
	// Without the teardown this would leave GOMAXPROCS goroutines.
	prev := runtime.GOMAXPROCS(max(runtime.GOMAXPROCS(0), 4))
	t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := runtime.NumGoroutine()
			built := 0
			configure = func(c *Stack, o Options) error {
				built = runtime.NumGoroutine()
				return tc.fail(c, o)
			}
			dev := &idleDev{}
			c, err := New(dev, &rec{}, Options{})
			if !errors.Is(err, boom) || c != nil {
				t.Fatalf("New = %v, %v; want nil, boom", c, err)
			}
			// The check means something only if the stack had started
			// goroutines of its own.
			if built <= before {
				t.Fatalf("stack started no goroutines (%d before, %d built)", before, built)
			}
			if n := settle(before); n > before {
				t.Fatalf("%d goroutines left after the failed New, %d before", n, before)
			}
			if dev.closed {
				t.Fatal("failed New closed the caller's device")
			}
		})
	}
}
