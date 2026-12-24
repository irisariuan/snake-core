//go:build !windows

package daemon

import (
	"bufio"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/flows"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
)

// TestSwitchFlows: the network extension's connections go to the session
// that runs, and are left alone while none does.
func TestSwitchFlows(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	if err := config.Default().Save(path); err != nil {
		t.Fatal(err)
	}
	sw, err := NewSwitch(path, func() (platform.System, error) { return newWatchSys(), nil }, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer sw.Close()
	srv := flows.NewServer(func(pid int) (config.App, bool) { return config.App{PID: pid}, true })
	sock := filepath.Join(dir, "f")
	ln, err := flows.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go srv.Serve(ln)
	want := func(when, do string) {
		t.Helper()
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		c.Write([]byte(`{"v":1,"pid":1,"dst":"203.0.113.1:443"}` + "\n"))
		if said, _ := bufio.NewReader(c).ReadString('\n'); strings.TrimSpace(said) != `{"do":"`+do+`"}` {
			t.Fatalf("%s: %s", when, said)
		}
	}
	want("before UseFlows", "pass")
	sw.UseFlows(srv)
	want("routing", "take")
	sw.Stop()
	want("stopped", "pass")
	if err := sw.Start(); err != nil {
		t.Fatal(err)
	}
	want("started again", "take")
	sw.Close()
	want("closed", "pass")
}
