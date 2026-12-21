package daemon

import (
	"os"
	"sync"
	"testing"

	"github.com/irisariuan/snake-core/inbound"
)

// fakeAwake stands for keepawake.Lock in tests.
type fakeAwake struct {
	mu   sync.Mutex
	held bool
}

func (f *fakeAwake) Hold(string) error  { f.mu.Lock(); f.held = true; f.mu.Unlock(); return nil }
func (f *fakeAwake) Renew(string) error { return nil }
func (f *fakeAwake) Release()           { f.mu.Lock(); f.held = false; f.mu.Unlock() }
func (f *fakeAwake) Held() bool         { f.mu.Lock(); defer f.mu.Unlock(); return f.held }

// testRules records the rules the daemons set.
var testRules struct {
	sync.Mutex
	last []inbound.Rule
	sets int
}

func TestMain(m *testing.M) {
	setInbound = func(_ []string, rules []inbound.Rule) error {
		testRules.Lock()
		testRules.last, testRules.sets = rules, testRules.sets+1
		testRules.Unlock()
		return nil
	}
	newAwake = func() awaker { return new(fakeAwake) }
	os.Exit(m.Run())
}
