package daemon

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// restarter is an Offline whose configuration has tunnels and whose
// restarts are recorded.
type restarter struct {
	*Offline
	cfg *config.Config
	got []string
	err error
}

func (r *restarter) Config() *config.Config { return r.cfg }
func (r *restarter) RestartTunnel(id string) error {
	r.got = append(r.got, id)
	return r.err
}

func TestRestartTunnelAPI(t *testing.T) {
	off, err := NewOffline(filepath.Join(t.TempDir(), "client.json"), NewLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	r := &restarter{Offline: off, cfg: &config.Config{Tunnels: []config.Tunnel{{ID: "home", Name: "Home", Type: config.TypeWireGuard}}}}
	api := httptest.NewServer(handler(r))
	defer api.Close()
	post := func(path string) int {
		resp, err := http.Post(api.URL+path, "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post("/v1/tunnels/nope/restart"); c != http.StatusNotFound {
		t.Fatalf("unknown tunnel: %d", c)
	}
	if c := post("/v1/tunnels/home/restart"); c != http.StatusOK || len(r.got) != 1 || r.got[0] != "home" {
		t.Fatalf("restart: %d %v", c, r.got)
	}
	r.err = ErrNotUsed
	if c := post("/v1/tunnels/home/restart"); c != http.StatusConflict {
		t.Fatalf("not used: %d", c)
	}
	r.err = ErrSwitchedOff
	if c := post("/v1/tunnels/home/restart"); c != http.StatusConflict {
		t.Fatalf("switched off: %d", c)
	}
	r.err = ErrMistake
	if c := post("/v1/tunnels/home/restart"); c != http.StatusInternalServerError {
		t.Fatalf("a mistake in Snake: %d", c)
	}
	// A tunnel that fails to come back still answers the status (its
	// error shows there).
	r.err = errors.New("handshake timed out")
	if c := post("/v1/tunnels/home/restart"); c != http.StatusOK {
		t.Fatalf("failed restart: %d", c)
	}
}

// After Close, a restart adds no tunnel to the stopped daemon.
func TestRestartAfterClose(t *testing.T) {
	d := &Daemon{closed: true, tunnels: map[string]running{}, errs: map[string]string{}}
	if err := d.RestartTunnel("home"); !errors.Is(err, ErrClosed) {
		t.Fatalf("got %v", err)
	}
	if len(d.tunnels) != 0 {
		t.Fatal("tunnel added after Close")
	}
}
