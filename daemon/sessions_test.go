package daemon

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

func TestSessionsFile(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "client.json")
	s := decide.NewSessions()
	f := keepSessions(conf, s, t.Logf)
	s.Load([]decide.SavedSession{{Policy: 1, Shared: true, Addr: netip.MustParseAddr("192.0.2.1"), Rule: "drop[ttl=-1]:x.example", Drop: true, At: time.Unix(1e9, 0)}})
	f.close()
	if _, err := os.Stat(f.path); err == nil {
		t.Error("written without a change")
	}
	f = keepSessions(conf, s, t.Logf)
	s.OnChange()
	f.close()
	st, err := os.Stat(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	again := decide.NewSessions()
	keepSessions(conf, again, t.Logf)
	if l := again.Permanent(); len(l) != 1 || !l[0].Shared || !l[0].Drop || l[0].Addr != netip.MustParseAddr("192.0.2.1") {
		t.Error(l)
	}
	if err := os.WriteFile(f.path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	keepSessions(conf, decide.NewSessions(), t.Logf) // a broken file is no reason not to start
}

// Sessions whose rule is gone end when a configuration is loaded or set.
func TestSessionsEndWithTheirRule(t *testing.T) {
	const x, y = "drop[ttl=-1]:x.example", "drop[ttl=-1]:y.example"
	path := filepath.Join(t.TempDir(), "client.json")
	cfg := func(rules ...string) *config.Config {
		c := config.Default()
		c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionBlock, Domains: rules}}
		return c
	}
	if err := cfg(x, y).Save(path); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("192.0.2.1")
	old := decide.NewSessions()
	f := keepSessions(path, old, t.Logf)
	old.Load([]decide.SavedSession{
		{Policy: 1, Name: "x.example", Addr: a, Rule: x, Drop: true, At: time.Unix(1e9, 0)},
		{Policy: 1, Name: "y.example", Addr: a, Rule: y, Drop: true, At: time.Unix(1e9, 1)},
		{Policy: 2, Name: "gone.example", Addr: a, Rule: x, Drop: true, At: time.Unix(1e9, 2)},
	})
	old.OnChange()
	f.close()

	d, err := Start(path, resolverSys{newWatchSys()}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if l := d.eng.Sessions().Permanent(); len(l) != 2 {
		t.Errorf("after loading: %+v", l)
	}
	if err := d.SetConfig(cfg(y)); err != nil {
		t.Error(err)
	}
	d.Close()
	b, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(b); !strings.Contains(got, "y.example") || strings.Contains(got, "x.example") || strings.Contains(got, "gone.example") {
		t.Error(got)
	}
}
