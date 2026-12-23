package daemon

import (
	"path/filepath"
	"testing"

	"github.com/irisariuan/snake-core/config"
)

// A change that panics (a mistake in how a rule is read) leaves no lock
// behind: phones go on after it (mobile.Core.Call).
func TestChangePanics(t *testing.T) {
	d := &Daemon{path: filepath.Join(t.TempDir(), "config.json"), cfg: config.Default()}
	fails := func(do func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		do()
	}
	fails(func() { d.changeConfig(func() (*config.Config, error) { panic("a mistake") }) })
	if !d.cfgMu.TryLock() {
		t.Error("no configuration can be saved any more")
	}
	d.mu.Lock()
	fails(func() { d.decideLocked(nil) })
	if !d.mu.TryLock() {
		t.Error("the status hangs")
	}
}
