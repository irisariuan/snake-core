package daemon

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// manyRules is a daemon whose policy has n site rules.
func manyRules(t testing.TB, n int) *Daemon {
	t.Helper()
	cfg := config.Default()
	p := config.Policy{ID: 1, Name: "p", Enabled: true, Action: config.ActionBlock}
	for i := range n {
		p.Domains = append(p.Domains, fmt.Sprintf("site%d.example", i))
	}
	cfg.Policies = []config.Policy{p}
	path := filepath.Join(t.TempDir(), "client.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	d, err := Start(path, newWatchSys(), func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

// Apps ask for the status all the time, so it does not compile the rules.
func TestStatusDoesNotCompile(t *testing.T) {
	few, many := manyRules(t, 1), manyRules(t, 3000)
	allocs := func(d *Daemon) float64 { return testing.AllocsPerRun(20, func() { d.Status() }) }
	a, b := allocs(few), allocs(many)
	if b > a+200 {
		t.Errorf("a status costs %v allocations with 3000 rules, %v with one", b, a)
	}
}

func BenchmarkStatus(b *testing.B) {
	d := manyRules(b, 10000)
	b.ReportAllocs()
	for b.Loop() {
		d.Status()
	}
}
