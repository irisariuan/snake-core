package daemon

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake-core/shared/synchome"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Switched on where the folder cannot be made it stays off, and the next time
// is like the first.
func TestSyncHomeNoFolder(t *testing.T) {
	d, call := controlDaemon(t, config.Default())
	d.sync.Start()
	dir, _ := synchome.Paths(d.path)
	if err := os.WriteFile(dir, nil, 0o600); err != nil { // in its place
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(freeTCP(t))
	if code, _ := call("PUT", "/v1/sync/home", `{"on":true,"port":`+port+`}`); code != http.StatusBadRequest || d.sync.Config().On {
		t.Errorf("%d, on: %v", code, d.sync.Config().On)
	}
	os.Remove(dir)
	if code, b := call("PUT", "/v1/sync/home", `{"on":true,"port":`+port+`}`); code != http.StatusOK || strings.Contains(b, "damaged") {
		t.Errorf("%d %s", code, b)
	}
}

// Two devices pair for syncing alone, share a document through this computer,
// and one is let in no more.
func TestSyncHome(t *testing.T) {
	d, call := controlDaemon(t, config.Default())
	d.sync.Start()
	view := func(method, path, body string) synchome.HomeView {
		t.Helper()
		code, b := call(method, path, body)
		var v synchome.HomeView
		if err := json.Unmarshal([]byte(b), &v); code != http.StatusOK || err != nil || strings.Contains(b, "PRIVATE") {
			t.Fatalf("%s %s: %d %s", method, path, code, b)
		}
		return v
	}
	if v := view("GET", "/v1/sync/home", ""); v.On || v.Status.Running || v.Damaged || v.Port != synchome.DefaultPort {
		t.Fatalf("%+v", v)
	}
	if entries, err := os.ReadDir(filepath.Dir(d.path)); err != nil || len(entries) != 1 {
		t.Errorf("files while off: %v %v", entries, err)
	}
	if code, b := call("POST", "/v1/sync/home/pair", "{}"); code != http.StatusConflict || !strings.Contains(b, "let devices sync through this computer first") {
		t.Errorf("pairing while off: %d %s", code, b)
	}
	// Refused, or nothing to clear: still no files.
	if code, b := call("PUT", "/v1/sync/home", `{"on":true,"port":`+itoa(pair.Port)+`}`); code != http.StatusBadRequest {
		t.Errorf("%d %s", code, b)
	}
	view("POST", "/v1/sync/home/clear", "")
	if entries, err := os.ReadDir(filepath.Dir(d.path)); err != nil || len(entries) != 1 {
		t.Errorf("files while off: %v %v", entries, err)
	}
	_, port, _ := net.SplitHostPort(freeTCP(t))
	if code, b := call("PUT", "/v1/control", `{"on":true,"port":`+port+`}`); code != http.StatusOK {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := call("PUT", "/v1/sync/home", `{"on":true,"port":`+port+`}`); code != http.StatusBadRequest || !strings.Contains(b, "choose another") {
		t.Errorf("the port that is taken: %d %s", code, b)
	}
	call("PUT", "/v1/control", `{"on":false}`)
	if v := view("PUT", "/v1/sync/home", `{"on":true,"port":`+port+`}`); !v.On || !v.Status.Running || v.Damaged {
		t.Fatalf("%+v", v)
	}

	base := "https://127.0.0.1:" + port
	join := func(name string) *http.Client {
		t.Helper()
		_, b := call("POST", "/v1/sync/home/pair", "{}") // icons to enter also without "colors"
		var st snakeypair.Status
		json.Unmarshal([]byte(b), &st)
		if len(st.Enter) == 0 {
			t.Fatal(b)
		}
		if _, err := snakeypair.JoinControl(t.Context(), d.pairListen, snakeypair.JoinOptions{Name: "Thief", Enter: true}); err == nil {
			t.Error("a device that wants to manage this computer pairs")
		}
		j, err := snakeypair.JoinSync(t.Context(), d.pairListen, snakeypair.JoinOptions{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		p, err := j.AnswerControl(snakeypair.Verdict{Entered: st.Enter})
		if err != nil {
			t.Fatal(err)
		}
		tk, err := control.ParseTicket(p.Ticket)
		if err != nil || itoa(tk.Port) != port {
			t.Fatalf("%+v %v", tk, err)
		}
		id, err := tls.X509KeyPair([]byte(p.Cert), []byte(p.Key))
		if err != nil {
			t.Fatal(err)
		}
		return controller(t, id, tk.Pin, control.ALPN)
	}
	phone, pc := join("Phone"), join("PC")
	const doc = `{"format":9,"sealed":{"key":"k","data":"eA=="}}`
	code, b := callAt(t, phone, "PUT", base+"/v1/sync", `{"over":"","doc":`+doc+`}`)
	var info synchome.Info
	if json.Unmarshal([]byte(b), &info); code != http.StatusOK || info.Tag == "" {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := callAt(t, pc, "GET", base+"/v1/sync", ""); code != http.StatusOK || !strings.Contains(b, `"by":"Phone"`) || !strings.Contains(b, doc) {
		t.Errorf("%d %s", code, b)
	}
	if code, b := callAt(t, pc, "PUT", base+"/v1/sync/link", "{}"); code != http.StatusOK {
		t.Errorf("%d %s", code, b)
	}
	// They have no right to anything else.
	for _, p := range []string{"/v1/status", "/v1/config", "/v1/control", "/v1/sync/home", "/v1/policies"} {
		if code, b := callAt(t, phone, "GET", base+p, ""); code != http.StatusNotFound {
			t.Errorf("%s: %d %s", p, code, b)
		}
	}
	// Through a tunnel only this port, and only while it is on.
	n := uint16(d.sync.Config().TCPPort())
	if d.ownPort(n) == nil || d.ownPort(n+1) != nil || d.ownPort(pair.Port) != nil {
		t.Error("the port for devices that come through a tunnel")
	}
	_, wgPort, _ := net.SplitHostPort(freeTCP(t))
	if code, b := call("PUT", "/v1/server", `{"wireguard":{"on":true,"port":`+wgPort+`}}`); code != http.StatusOK {
		t.Fatalf("%d %s", code, b)
	}
	if _, b := callAt(t, pc, "GET", base+"/v1/sync", ""); !strings.Contains(b, `"wireguard_key":"`) || strings.Contains(b, "server_pin") {
		t.Errorf("its tunnels: %s", b)
	}
	if len(d.ctl.View().Controllers) != 0 {
		t.Error("it may manage this computer")
	}
	if v := view("GET", "/v1/sync/home", ""); len(v.Devices) != 2 || v.Doc != info || v.Link != "PC" || len(v.Copies) != 0 {
		t.Errorf("%+v", v)
	}

	if v := view("DELETE", "/v1/sync/home/devices/PC", ""); len(v.Devices) != 1 || v.Link != "" {
		t.Errorf("%+v", v)
	}
	if code, b := callAt(t, pc, "GET", base+"/v1/sync", ""); code == http.StatusOK {
		t.Errorf("it still reads: %s", b)
	}
	if code, b := call("DELETE", "/v1/sync/home/devices/PC", ""); code != http.StatusNotFound || !strings.Contains(b, "no such device syncs through this computer") {
		t.Errorf("%d %s", code, b)
	}

	// Put back a copy, and begin anew after damage.
	callAt(t, phone, "PUT", base+"/v1/sync", `{"over":"`+info.Tag+`","doc":`+doc+`}`)
	v := view("GET", "/v1/sync/home", "")
	if len(v.Copies) != 1 || v.Copies[0] != info {
		t.Fatalf("%+v", v)
	}
	if v = view("POST", "/v1/sync/home/restore", `{"tag":"`+info.Tag+`"}`); v.Doc.Line == info.Line {
		t.Errorf("%+v", v)
	}
	if code, _ := call("POST", "/v1/sync/home/restore", `{"tag":"x"}`); code != http.StatusNotFound {
		t.Error(code)
	}
	dir, _ := synchome.Paths(d.path)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if v = view("GET", "/v1/sync/home", ""); !v.Damaged || v.Trouble == "" {
		t.Errorf("%+v", v)
	}
	// Saving the settings again is no answer to that.
	if v = view("PUT", "/v1/sync/home", `{"on":true,"port":`+port+`}`); !v.Damaged {
		t.Errorf("%+v", v)
	}
	if v = view("POST", "/v1/sync/home/clear", ""); v.Damaged || v.Doc.Tag != "" {
		t.Errorf("%+v", v)
	}
	if v = view("PUT", "/v1/sync/home", `{"on":false}`); v.On || v.Status.Running || len(v.Devices) != 1 || d.ownPort(n) != nil {
		t.Errorf("%+v", v)
	}
}
