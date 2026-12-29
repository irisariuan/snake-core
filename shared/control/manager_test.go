package control

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// A router's Manager: its own words, the firewall told of every change, and
// controllers kept to what is theirs.
func TestManager(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.json")
	var waits snakeypair.Waits
	defer waits.Close(ErrNoController)
	changed := 0
	o := ManagerOptions{
		// Who may connect counts for pairing too.
		Options: Options{Allow: func(netip.Addr) bool { return false }},
		Path:    path, This: "this router", Restart: "restart Snake", Name: func() string { return "Router" }, Waits: &waits,
		Pair: func() snakeypair.WaitOptions {
			return snakeypair.WaitOptions{Listen: "127.0.0.1:0", Addrs: []string{"127.0.0.1"}}
		},
		Changed: func() { changed++ },
	}
	m := NewManager(o)
	defer m.Close()
	m.Start()
	mux := http.NewServeMux()
	m.Routes(mux)
	PolicyRoutes(mux, func() []PolicySwitch { return []PolicySwitch{{ID: 1, Name: "TV"}} }, func(id int, on bool) error {
		if id != 1 {
			return ErrNoPolicy
		}
		return nil
	})
	call := func(h http.Handler, method, path, body string, code int, want string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		if w.Code != code || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
	}
	call(mux, "POST", "/v1/control/pair", `{"colors":true}`, http.StatusConflict, "let devices manage this router first")
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	if err := m.Set(true, ln.Addr().(*net.TCPAddr).Port); err != nil || changed != 1 {
		t.Fatalf("switched on: %v, %d changes", err, changed)
	}
	call(mux, "GET", "/v1/control/pair", "", http.StatusNotFound, "no pairing")
	call(mux, "POST", "/v1/control/pair", `{"colors":true}`, http.StatusOK, `"waiting"`)
	if st, _ := m.PairStatus(""); len(st.Addresses) != 1 {
		t.Fatalf("addresses %v", st.Addresses)
	} else if c, err := net.Dial("tcp", st.Addresses[0]); err != nil {
		t.Fatal(err)
	} else {
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("who may not connect can pair: %v", err)
		}
		c.Close()
	}
	if _, err := waits.Status(pair.Tunnel, ""); err != snakeypair.ErrNoPairing {
		t.Errorf("the snakey server sees the pairing: %v", err)
	}
	_, _, pin, _ := auth.GenerateIdentity("Phone")
	if _, _, _, err := m.Add(pair.Device{Name: "Phone", Pin: pin}, ""); err != nil {
		t.Fatal(err)
	}

	far := Only(mux, "GET /v1/policies", "POST /v1/policies/{id}")
	call(far, "GET", "/v1/policies", "", http.StatusOK, `"TV"`)
	call(far, "POST", "/v1/policies/1", `{"on":true}`, http.StatusOK, `"TV"`)
	call(far, "POST", "/v1/policies/2", `{"on":true}`, http.StatusNotFound, "no such policy")
	call(far, "POST", "/v1/policies/1", `{}`, http.StatusBadRequest, "say")
	for _, p := range []string{"GET /v1/control", "PUT /v1/control", "POST /v1/control/pair", "DELETE /v1/control/controllers/Phone", "DELETE /v1/policies"} {
		method, path, _ := strings.Cut(p, " ")
		call(far, method, path, `{"on":false}`, http.StatusForbidden, "on the computer itself")
	}

	call(mux, "PUT", "/v1/control", `{"on":false}`, http.StatusOK, `"Phone"`)
	if st, _ := waits.Status(pair.Control, ""); st.State != snakeypair.StateCanceled {
		t.Errorf("still pairing: %+v", st)
	}
	if _, _, _, err := m.Add(pair.Device{Name: "TV", Pin: pin}, ""); err == nil || err.Error() != "managing this router was switched off" {
		t.Errorf("paired while off: %v", err)
	}

	os.WriteFile(path, []byte("{"), 0o600)
	bad := NewManager(o)
	defer bad.Close()
	bad.Start()
	if err := bad.Set(true, 0); err == nil || !strings.HasSuffix(err.Error(), "fix or remove it and restart Snake") {
		t.Errorf("a file that cannot be read: %v", err)
	}
}

// Another list of devices with a port of its own: the port that this package
// has for managing is one like any other.
func TestManagerPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sync.json")
	var waits snakeypair.Waits
	defer waits.Close(ErrNoController)
	o := ManagerOptions{Path: path, Name: func() string { return "Mac" }, Waits: &waits, Port: 7447}
	m := NewManager(o)
	defer m.Close()
	for _, c := range []struct{ set, want int }{{DefaultPort, DefaultPort}, {0, 7447}, {7447, 7447}} {
		if err := m.Set(false, c.set); err != nil {
			t.Fatal(err)
		}
		again := NewManager(o)
		again.Start()
		if a, b := m.View().Port, again.View().Port; a != c.want || b != c.want {
			t.Errorf("%d: %d, then %d", c.set, a, b)
		}
		again.Close()
	}
	o.Taken = func(port int) error { return ErrNoController }
	taken := NewManager(o)
	defer taken.Close()
	if err := taken.Set(true, 0); !errors.Is(err, ErrNoController) || taken.Config().On {
		t.Error(err)
	}
}
