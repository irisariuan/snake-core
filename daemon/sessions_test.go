package daemon

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/decide"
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
