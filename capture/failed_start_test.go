package capture

import (
	"errors"
	"os"
	"runtime"
	"strings"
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

// processors counts the gVisor TCP processor goroutines that are running.
// Only these are counted, so other goroutines of earlier tests still on
// their way out cannot skew the result. Stack.Close waits for its own
// processors, but the program-side stacks of the netstack tests
// (wireguard-go's netstack) are closed without waiting.
func processors() int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Count(string(buf[:n]), "created by gvisor.dev/gvisor/pkg/tcpip/transport/tcp.(*dispatcher).startLocked")
		}
		buf = make([]byte, 2*len(buf))
	}
}

// running counts the gVisor TCP processors that have not yet told the
// stack they stopped: those still waiting for work, handling an
// endpoint, or releasing their sleeper. processor.start signals the
// WaitGroup that the protocol's Wait waits on in its last deferred call,
// after all of these (transport/tcp/dispatcher.go, processor.start), so
// once Close has waited none can be left. One that already signalled may
// still be on its way out of the goroutine, so processors() could still
// see it: running does not count it.
func running() int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if !strings.Contains(g, "created by gvisor.dev/gvisor/pkg/tcpip/transport/tcp.(*dispatcher).startLocked") {
			continue
		}
		if strings.Contains(g, "sleep.(*Sleeper).Fetch") ||
			strings.Contains(g, "sleep.(*Sleeper).Done") ||
			strings.Contains(g, "transport/tcp.handle") {
			count++
		}
	}
	return count
}

// settle waits until at most want processors run, and returns the last
// count seen.
func settle(want int) int {
	n := processors()
	for end := time.Now().Add(5 * time.Second); n > want && time.Now().Before(end); n = processors() {
		time.Sleep(10 * time.Millisecond)
	}
	return n
}

// A New that fails after the gVisor stack exists must not leave the
// stack's goroutines behind, and must leave the device to the caller.
func TestNewFailureTearsDownStack(t *testing.T) {
	orig := configure
	t.Cleanup(func() { configure = orig })
	boom := errors.New("boom")
	cases := []struct {
		name string
		fail func(c *Stack, o Options) error
	}{
		{"before the NIC", func(*Stack, Options) error { return boom }},
		{"after the NIC", func(c *Stack, o Options) error {
			if err := orig(c, o); err != nil {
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
			// Earlier tests' stacks are closed but may still be stopping.
			if n := settle(0); n > 0 {
				t.Fatalf("%d TCP processors of earlier stacks still running", n)
			}
			before := 0
			built := 0
			configure = func(c *Stack, o Options) error {
				built = processors()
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
				t.Fatalf("stack started no TCP processors (%d before, %d built)", before, built)
			}
			if n := settle(before); n > before {
				t.Fatalf("%d TCP processors left after the failed New, %d before", n, before)
			}
			if dev.closed {
				t.Fatal("failed New closed the caller's device")
			}
		})
	}
}
