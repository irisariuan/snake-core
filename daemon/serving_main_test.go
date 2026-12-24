package daemon

import (
	"os"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/inbound"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension/worker"
)

// fakeAwake stands for keepawake.Lock in tests.
type fakeAwake struct {
	mu    sync.Mutex
	held  bool
	holds int
	err   error // what Hold answers
	lost  func()
}

func (f *fakeAwake) Hold(string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.holds++
	if f.err == nil {
		f.held = true
	}
	return f.err
}
func (f *fakeAwake) Release()   { f.mu.Lock(); f.held = false; f.mu.Unlock() }
func (f *fakeAwake) Held() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.held }
func (f *fakeAwake) fail(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

// testRules records the rules the daemons set.
var testRules struct {
	sync.Mutex
	last []inbound.Rule
	sets int
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == worker.Arg { // as in cmd/snaked
		os.Exit(worker.Main(os.Args[2:]))
	}
	setInbound = func(_ []string, rules []inbound.Rule) error {
		testRules.Lock()
		testRules.last, testRules.sets = rules, testRules.sets+1
		testRules.Unlock()
		return nil
	}
	newAwake = func(lost func()) awaker { return &fakeAwake{lost: lost} }
	awakeRetry = time.Millisecond
	os.Exit(m.Run())
}

// apply applies cfg without saving it.
func (d *Daemon) apply(cfg *config.Config) {
	d.mu.Lock()
	d.next = cfg
	d.mu.Unlock()
	d.applyNext()
}
