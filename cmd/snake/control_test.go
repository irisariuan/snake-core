package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/daemon"
)

// slow, if set, runs before a call is answered.
var slow atomic.Pointer[func(call string)]

// startLog answers each "METHOD /path" with its JSON and logs the calls
// with their bodies.
func startLog(t *testing.T, answers map[string]string) func() []string {
	t.Helper()
	log := make(chan string, 100)
	// t.TempDir() with a long test name is too long a path for a socket on
	// macOS.
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	*socket = testSocket(dir)
	ln, err := daemon.Listen(*socket, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		call := r.Method + " " + r.URL.EscapedPath()
		line := call
		if r.URL.RawQuery != "" {
			line += "?" + r.URL.RawQuery
		}
		if f := slow.Load(); f != nil {
			(*f)(call)
		}
		log <- strings.TrimSpace(line + " " + string(b))
		a, ok := answers[call]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			a = `{"error":"this can only be done on the computer itself"}`
		}
		io.WriteString(w, a)
	})}
	// The program keeps connections open for its next call. Without this a
	// test may reuse one to the server an earlier test just closed.
	srv.SetKeepAlivesEnabled(false)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return func() (calls []string) {
		for {
			select {
			case c := <-log:
				calls = append(calls, c)
			default:
				return calls
			}
		}
	}
}

func snake(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return printed(t, func() error { return run(args[0], args[1:]) })
}

func TestControlCommand(t *testing.T) {
	view := `{"on":true,"port":7446,"controllers":[{"name":"Ph\u001bone","added":"2026-12-21T10:00:00Z"}],"status":{"running":true,"seen":[]}}`
	calls := startLog(t, map[string]string{"GET /v1/control": view, "PUT /v1/control": view, "DELETE /v1/control/controllers/My%2Fphone": view})
	out, err := snake(t, "control")
	if err != nil || !strings.Contains(out, "7446") || !strings.Contains(out, "Ph?one") {
		t.Fatalf("%v\n%s", err, out)
	}
	calls()
	for _, c := range []struct{ args, want string }{
		{"control on", `PUT /v1/control {"on":true,"port":7446}`},
		{"control on port=9000", `PUT /v1/control {"on":true,"port":9000}`},
		{"control off", `PUT /v1/control {"on":false,"port":7446}`},
		{"control remove My/phone", "DELETE /v1/control/controllers/My%2Fphone"},
	} {
		if _, err := snake(t, strings.Fields(c.args)...); err != nil {
			t.Fatalf("%s: %v", c.args, err)
		}
		if got := calls(); got[len(got)-1] != c.want {
			t.Errorf("%s: %q", c.args, got)
		}
	}
	for _, bad := range []string{"control on 9000", "control on port=x", "control off now", "control remove", "control what"} {
		if _, err := snake(t, strings.Fields(bad)...); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

func TestOnAnotherComputer(t *testing.T) {
	sw := `[{"id":0,"name":"Zero","on":false},{"id":1,"name":"Work","on":true,"text":"Direct"},{"id":2,"name":"Ads","on":false,"folder_off":true,"text":"Off"}]`
	calls := startLog(t, map[string]string{
		"GET /v1/computers":              `[{"id":"a1","name":"Desk","addr":"192.168.1.4:7446"},{"id":"b2","name":"Twin"},{"id":"c3","name":"twin"}]`,
		"GET /v1/remote/a1/status":       `{"version":"v\u001b[2J","interface":"snake0","paused":{}}`,
		"GET /v1/remote/a1/policies":     sw,
		"POST /v1/remote/a1/policies/2":  sw,
		"POST /v1/remote/a1/pause":       `{}`,
		"PUT /v1/computers/a1":           `{"id":"a1","name":"Desk","addr":"192.168.1.9:7446"}`,
		"DELETE /v1/computers/a1":        `[]`,
		"GET /v1/remote/a1/server":       `{"config":{"devices":[{"name":"a\u200db","pin":"p"}]}}`,
		"PUT /v1/remote/a1/server":       `{"config":null}`,
		"GET /v1/remote/a1/server/pair":  `{}`,
		"POST /v1/remote/a1/server/pair": `{"id":"p","state":"failed","error":"stopped there"}`,
	})
	defer func() { *onName, remote = "", "" }()
	*onName = "desk"
	last := func() string { c := calls(); return c[len(c)-1] }
	if out, err := snake(t, "status"); err != nil || last() != "GET /v1/remote/a1/status" || !strings.Contains(out, "paused until snake resume") || strings.Contains(out, "\x1b") {
		t.Errorf("status: %v %s", err, out)
	}
	if out, err := snake(t, "policies"); err != nil || !strings.Contains(out, "its folder is off") {
		t.Errorf("policies: %v %s", err, out)
	}
	if _, err := snake(t, "enable", "ads"); err != nil || last() != `POST /v1/remote/a1/policies/2 {"on":true}` {
		t.Errorf("enable: %v", err)
	}
	if _, err := snake(t, "enable", "nothing"); err == nil {
		t.Error("an unknown policy must be an error")
	}
	calls()
	*onName = " "
	if _, err := snake(t, "disable", "work"); err == nil || len(calls()) != 0 {
		t.Errorf("an empty name ran it here: %v", err)
	}
	*onName = "desk"
	calls()
	*onName = ""
	for _, c := range []string{"status -on desk", "stop --on desk", "mode connected -on=desk", "server invite -on desk"} {
		if _, err := snake(t, strings.Fields(c)...); err == nil || len(calls()) != 0 {
			t.Errorf("%s ran here: %v", c, err)
		}
	}
	*onName = "desk"
	// What is read there and sent back is not altered.
	if _, err := snake(t, "server", "set", "host=a"); err != nil || !strings.Contains(last(), "\u200d") {
		t.Errorf("a device's name was changed: %v", err)
	}
	if _, err := snake(t, "pause", "5"); err != nil || last() != `POST /v1/remote/a1/pause {"minutes":5}` {
		t.Errorf("pause: %v", err)
	}
	if err := pairWith(serverPairing, "", strings.NewReader(""), nil); err == nil || !strings.Contains(err.Error(), "stopped there") {
		t.Errorf("pairing there: %v", err)
	}
	calls()
	for _, c := range []string{"start", "stop", "control", "computers"} {
		if _, err := snake(t, c); err == nil || len(calls()) != 0 {
			t.Errorf("%s ran on another computer: %v", c, err)
		}
	}
	*onName = "twin"
	if _, err := snake(t, "status"); err == nil || !strings.Contains(err.Error(), "use the id") {
		t.Errorf("two of a name: %v", err)
	}
	*onName = ""
	if _, err := snake(t, "computers", "set", "desk", "address=192.168.1.9"); err != nil || last() != `PUT /v1/computers/a1 {"addr":"192.168.1.9"}` {
		t.Errorf("set: %v", err)
	}
	if _, err := snake(t, "computers", "remove", "a1"); err != nil || last() != "DELETE /v1/computers/a1" {
		t.Errorf("remove: %v", err)
	}
}

func TestJoinComputer(t *testing.T) {
	pairPath := "POST /v1/computers/pair"
	icons := `{"id":"p1","icons":[{"n":3,"name":"anchor"},{"n":8,"name":"kite"}]}`
	answers := map[string]string{pairPath: icons, pairPath + "/p1/answer": `{"id":"a1","name":"Desk","addr":"192.168.1.4:7446"}`,
		"GET /v1/computers/nearby": `[{"name":"Desk","addr":"192.168.1.4:7445"}]`}
	calls := startLog(t, answers)
	join := func(type_ func(io.Writer), stop chan os.Signal) (string, error) {
		mine, theirs := net.Pipe()
		screen.Store("")
		go func() {
			awaitPrinted(t, "Are they the same?")
			type_(mine)
			mine.Close()
		}()
		return printed(t, func() error { return joinComputer("192.168.1.4", "Laptop", theirs, stop) })
	}
	verdict := func() bool {
		c := calls()
		_, body, _ := strings.Cut(c[len(c)-1], "/answer ")
		var m struct{ Match *bool }
		if json.Unmarshal([]byte(body), &m); m.Match == nil {
			t.Fatalf("not answered: %q", c)
		}
		return *m.Match
	}
	out, err := join(func(w io.Writer) { io.WriteString(w, "what\nyes\n") }, nil)
	if err != nil || !verdict() {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"1. anchor", "2. kite", "Write yes or no", "confirm on the other", "paired: Desk"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	answers[pairPath+"/p1/answer"] = `{"error":"the icons differ"}`
	if _, err := join(func(w io.Writer) { io.WriteString(w, "no\n") }, nil); err == nil || verdict() {
		t.Errorf("no: %v", err)
	}
	if _, err := join(func(io.Writer) {}, nil); err == nil || verdict() {
		t.Errorf("end of input: %v", err)
	}
	stop := make(chan os.Signal, 1)
	if _, err := join(func(io.Writer) { stop <- os.Interrupt; time.Sleep(100 * time.Millisecond) }, stop); err == nil || verdict() {
		t.Errorf("interrupt: %v", err)
	}
	// Ctrl-C while the other side has not confirmed yet.
	hold := make(chan struct{})
	wait := func(call string) {
		if strings.HasSuffix(call, "/answer") {
			stop <- os.Interrupt
			<-hold
		}
	}
	slow.Store(&wait)
	_, err = join(func(w io.Writer) { io.WriteString(w, "yes\n"); time.Sleep(time.Second) }, stop)
	slow.Store(nil)
	close(hold)
	time.Sleep(50 * time.Millisecond) // the call left behind ends
	if err == nil || !strings.Contains(err.Error(), "still paired") {
		t.Errorf("interrupt after yes: %v", err)
	}
}

func TestJoinComputerByEntering(t *testing.T) {
	pairPath := "POST /v1/computers/pair"
	calls := startLog(t, map[string]string{pairPath: `{"id":"p1","enter":true,"icons":[]}`,
		pairPath + "/p1/answer": `{"id":"a1","name":"Desk","addr":"192.168.1.4:7446"}`})
	mine, theirs := net.Pipe()
	screen.Store("")
	go func() {
		awaitPrinted(t, "Icons: ")
		io.WriteString(mine, "red key blue fork\n?\nred key blue fork green gaze yel bell purple priv\n")
		mine.Close()
	}()
	out, err := printed(t, func() error { return joinComputer("192.168.1.4", "Laptop", theirs, nil) })
	c := calls()
	if err != nil || !strings.Contains(c[len(c)-1], `{"entered":[{"n":6,"color":0},{"n":0,"color":3},{"n":1,"color":2},{"n":47,"color":1},{"n":8,"color":4}]}`) || !strings.Contains(out, "that was 2") || !strings.Contains(out, "Dish, Tower") || !strings.Contains(out, "paired: Desk") {
		t.Fatalf("%v %q\n%s", err, c, out)
	}
}

// The settings of another computer: read as they are, shown clean, sent
// back with the revision they were read at.
func TestSettingsOfAnotherComputer(t *testing.T) {
	calls := startLog(t, map[string]string{
		"GET /v1/computers": `[{"id":"a1","name":"Desk"}]`,
		"GET /v1/remote/a1/config": `{"version":1,"mode":"isolated","revision":"r-1","rule_lists":[{"name":"\u009bx\u200d\udb40\udc01"}],` +
			`"tunnels":[{"id":"home","name":"Ho\u009bme","type":"snakey","enabled":true,"conf":"{}"}]}`,
		"PUT /v1/remote/a1/config":         `{}`,
		"GET /v1/remote/a1/records":        `[{"via":"home","name":"a\u009bb"}]`,
		"POST /v1/remote/a1/snakey/import": `{"conf":"{}","pin":"p"}`,
	})
	defer func() { *onName, remote, remoteName = "", "", "" }()
	*onName = "desk"
	const dirty = "\u009b"
	last := func() string { c := calls(); return c[len(c)-1] }
	if _, err := snake(t, "mode", "connected"); err != nil {
		t.Fatal(err)
	}
	if c := last(); !strings.HasPrefix(c, `PUT /v1/remote/a1/config?revision=r-1 `) || !strings.Contains(c, dirty+"x\u200d") || !strings.Contains(c, `"connected"`) {
		t.Errorf("mode: %q", c)
	}
	out, err := snake(t, "config")
	var back struct {
		RuleLists []struct{ Name string } `json:"rule_lists"`
	}
	if json.Unmarshal([]byte(out), &back); err != nil || strings.Contains(out, dirty) || back.RuleLists[0].Name != dirty+"x\u200d\U000e0001" {
		t.Errorf("config: %v %q", err, out)
	}
	if _, err := snake(t, "activity", "-n", "-1"); err == nil || !strings.Contains(err.Error(), "0 or more") {
		t.Errorf("less than no connections: %v", err)
	}
	if out, err := snake(t, "activity", "-n", "0"); err != nil || strings.Contains(out, "through") {
		t.Errorf("no connections: %v %q", err, out)
	}
	if out, err := snake(t, "activity"); err != nil || strings.Contains(out, dirty) || !strings.Contains(out, "through Ho?me") {
		t.Errorf("activity: %v %q", err, out)
	}
	file := t.TempDir() + "/c.json"
	os.WriteFile(file, []byte(out), 0o600)
	if _, err := snake(t, "config", file); err != nil || !strings.HasPrefix(last(), "PUT /v1/remote/a1/config?revision=r-1 ") {
		t.Errorf("config from a file: %v", err)
	}
	if _, err := snake(t, "snakey", "snakey:x"); err != nil {
		t.Errorf("snakey: %v", err)
	}
	if c := calls(); !strings.Contains(strings.Join(c, "\n"), `"name":"Desk"`) {
		t.Errorf("the key is made there, for %q", c)
	}
	if out, err := snake(t, "remove", "home"); err != nil || strings.Contains(out, dirty) || strings.Contains(last(), `"conf"`) {
		t.Errorf("remove: %v %q", err, out)
	}
	// An older Snake there.
	if _, err := snake(t, "test", "example.com"); err == nil || !strings.Contains(err.Error(), "update Snake there") {
		t.Errorf("an old one: %v", err)
	}
}

func TestNamesShownHere(t *testing.T) {
	startLog(t, map[string]string{
		"GET /v1/config": `{"version":1,"mode":"isolated","policies":[{"id":1,"name":"P\u001b]0;x\u0007\nQ\u009b"}],"tunnels":[{"id":"h","name":"H\u001b[2J","type":"snakey","conf":"{}"}]}`,
		"GET /v1/status": `{"tunnels":[{"id":"h","name":"H\u001b[2J","type":"snakey"}]}`,
	})
	for _, c := range []string{"policies", "tunnels", "status"} {
		if out, err := snake(t, c); err != nil || strings.Contains(out, "\x1b") || !strings.Contains(out, "?") || strings.Contains(out, "\nQ") {
			t.Errorf("%s: %v %q", c, err, out)
		}
	}
	*asJSON = true
	defer func() { *asJSON = false }()
	if out, err := snake(t, "policies"); err != nil || strings.Contains(out, "\u009b") {
		t.Errorf("as JSON: %v %q", err, out)
	}
}

func TestAppNameOfAWindowsComputer(t *testing.T) {
	defer func() { remote = "" }()
	remote = "a1"
	var r record
	r.App.Path = `C:\Program Files\Mozilla Firefox\firefox.exe`
	if n := appName(r); n != "firefox.exe" {
		t.Error(n)
	}
}

func TestNewerSettingsOfAnotherComputer(t *testing.T) {
	defer func() { *onName, remote, remoteName = "", "", "" }()
	*onName = "desk"
	// A newer Snake there: what this one does not know is not removed, and
	// a file goes as it is.
	settings := func(more string) string {
		return `{"version":1,"mode":"isolated","revision":"r-2","tunnels":[],"policies":[{"id":1,"name":"P","enabled":true` + more + `}]}`
	}
	newer := settings(`,"shield":true`)
	answers := map[string]string{
		"GET /v1/computers":        `[{"id":"a1","name":"Desk"}]`,
		"GET /v1/remote/a1/config": newer,
		"PUT /v1/remote/a1/config": `{}`,
	}
	calls := startLog(t, answers)
	for _, more := range []string{`,"shield":true`, `,"shield":false`, `,"at2":0`, `,"groups":{"Office":""}`} {
		answers["GET /v1/remote/a1/config"] = settings(more)
		if _, err := snake(t, "mode", "connected"); err == nil || !strings.Contains(err.Error(), "update Snake on this computer") {
			t.Errorf("a newer one with %s: %v", more, err)
		}
	}
	file := t.TempDir() + "/c.json"
	os.WriteFile(file, []byte(newer), 0o600)
	if _, err := snake(t, "config", file); err != nil || !strings.Contains(strings.Join(calls(), "\n"), `"shield":true`) {
		t.Errorf("a newer one's file: %v %q", err, calls())
	}
}
