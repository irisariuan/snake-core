//go:build !windows

package daemon

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/flows"
	"github.com/irisariuan/snake-core/platform"
)

type namedSys struct {
	*watchSys
	name string
	app  func(netip.AddrPort) config.App
}

func (s namedSys) Name() string { return s.name }
func (s namedSys) App(_ string, src, _ netip.AddrPort) config.App {
	if s.app == nil {
		return config.App{}
	}
	return s.app(src)
}

// TestSwitchFollowsExtension: chosen, Apple's extension carries the
// connections while it runs, and the virtual interface otherwise.
func TestSwitchFollowsExtension(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, Name: "no", Enabled: true, Action: config.ActionBlock, CIDRs: []string{"203.0.113.0/24"}}}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	sw, err := NewSwitch(path, func() (platform.System, error) { return namedSys{newWatchSys(), "utun", nil}, nil }, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer sw.Close()
	sw.flowsGrace = 10 * time.Millisecond
	h := sw.Handler()
	do := func(method, url, body string) (int, CaptureStatus, Status) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, url, strings.NewReader(body)))
		var c CaptureStatus
		var s Status
		json.Unmarshal(w.Body.Bytes(), &c)
		json.Unmarshal(w.Body.Bytes(), &s)
		return w.Code, c, s
	}
	if code, _, _ := do("GET", "/v1/capture", ""); code != http.StatusNotFound {
		t.Fatalf("without an extension: %d", code)
	}

	srv := flows.NewServer(func(int) config.App { return config.App{} })
	sw.UseFlows(srv, func() (platform.System, error) { return namedSys{newWatchSys(), "ext", srv.App}, nil })
	sock := filepath.Join(dir, "f")
	ln, err := flows.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go srv.Serve(ln)

	send := func(line string) (net.Conn, string) {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		c.Write([]byte(line + "\n"))
		said, _ := bufio.NewReader(c).ReadString('\n')
		return c, strings.TrimSpace(said)
	}
	flow := func() string {
		c, said := send(`{"v":1,"kind":"tcp","pid":1,"dst":"203.0.113.1:443"}`)
		c.Close()
		return said
	}
	uses := func(name string, active bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			_, _, st := do("GET", "/v1/status", "")
			_, c, _ := do("GET", "/v1/capture", "")
			if st.Interface == name && c.Active == active {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("uses %q (%+v), want %q", st.Interface, c, name)
			}
		}
	}

	hello, _ := send(`{"v":1,"kind":"hello"}`)
	// Running but not chosen: it leaves everything to the interface.
	uses("utun", false)
	if said := flow(); said != `{"do":"pass"}` {
		t.Fatalf("not chosen: %s", said)
	}
	if code, c, _ := do("PUT", "/v1/capture", `{"extension":true}`); code != 200 || !c.Extension || !c.Connected || !c.Active {
		t.Fatalf("chosen: %d %+v", code, c)
	}
	uses("ext", true)
	if said := flow(); said != `{"do":"take"}` {
		t.Fatalf("chosen: %s", said)
	}
	// It goes away and comes back.
	hello.Close()
	uses("utun", false)
	hello, _ = send(`{"v":1,"kind":"hello"}`)
	uses("ext", true)
	// Snake is quit: nothing is routed.
	do("POST", "/v1/stop", "")
	if said := flow(); said != `{"do":"pass"}` {
		t.Fatalf("stopped: %s", said)
	}
	do("POST", "/v1/start", "")
	uses("ext", true)
	if code, c, _ := do("PUT", "/v1/capture", `{"extension":false}`); code != 200 || c.Extension || c.Active {
		t.Fatalf("no longer chosen: %d %+v", code, c)
	}
	uses("utun", false)
	if code, _, _ := do("PUT", "/v1/capture", `{}`); code != http.StatusBadRequest {
		t.Fatalf("empty choice: %d", code)
	}
	hello.Close()
}
