package inspect

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// What stands behind then counts once the extension in front of it has answered and did
// not block, also if it changed nothing.
func TestThenAfterExtension(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	host := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
	defer host.Close()
	all := func(name, code string, watch bool) extension.Source {
		return extension.Source{Name: name, Allowed: true, Watch: watch, Code: "function request(r) {" + code + "}\nfunction answer(r) {" + code + "}\nfunction websocket(r) {" + code + "}"}
	}
	host.Set([]extension.Source{
		all("ok", "", false), all("bad", "throw new Error('no')", false), all("stop", "return 'block'", false), all("sees", "return 'block'", true),
		all("sees-bad", "throw new Error('no')", true), {Name: "sees-none", Allowed: true, Watch: true, Code: "var a = 1"},
		all("adds", "if (r.headers) r.headers['x-e'] = ['1']; else r.text += 'e'", false),
		{Name: "off", Code: "function request() {}"},
		{Name: "fakes", Allowed: true, Code: "function request() { return reply({status: 203, body: 'made'}) }"},
	})
	// says gives the headers of the request, those of the answer, and a message.
	says := func(rules string) string {
		t.Helper()
		d, errs := interception.Compile("@rules 2.1\n@place mitm\nvar v = 'no'\n"+rules+"\na.test/see and $v == 'yes' -> set_header('X-See', 'yes', in: response)", nil)
		if len(errs) > 0 {
			t.Fatalf("%s: %v", rules, errs)
		}
		with := d.For(interception.Conn{Site: "a.test", Sessions: ruleset.NewSessions()})
		one := func(path, message string) string {
			x := Begin(Options{Hub: h, Host: "a.test", Proto: "http/1.1", Rules: with, Extensions: host})
			req, _ := http.NewRequest("GET", "https://a.test"+path, nil)
			req.Header = http.Header{}
			r := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("body"))}
			if message != "" {
				req.Header.Set("Upgrade", "websocket")
				r = &http.Response{StatusCode: 101, Header: http.Header{"Upgrade": {"websocket"}}, Body: &fakeSite{Reader: bytes.NewReader(append([]byte{0x81, byte(len(message))}, message...))}}
			}
			if x.Request(req, "a.test") {
				return "blocked"
			}
			if x.Response(r, "a.test") {
				return "answer blocked"
			}
			b, _ := io.ReadAll(r.Body)
			if message != "" && len(b) > 1 {
				return string(b[2:])
			}
			out := string(b)
			for _, n := range []string{"X-A", "X-E"} {
				if v := req.Header.Get(n); v != "" {
					out += " " + n + "=" + v
				}
				if v := r.Header.Get(n); v != "" {
					out += " answer " + n + "=" + v
				}
			}
			if r.Header.Get("X-See") != "" {
				out += " set"
			}
			return out
		}
		return one("/a", "") + "; " + one("/see", "") + "; " + one("/ws", "one")
	}
	for _, x := range []struct{ rules, want string }{
		{"a.test/a -> run('ok', in: request) then set_header('X-A', '1', in: request) then replace('body', 'text', in: response_body)", "text X-A=1; body; one"},
		{"a.test/a -> run('ok', in: request) then set($v, 'yes')", "body; body set; one"},
		{"a.test/a -> run('ok', in: response) then set($v, 'yes')", "body; body set; one"},
		{"a.test/a -> run('adds', in: request) then run('ok', in: response) then set_header('X-A', '1', in: response)", "body answer X-A=1 X-E=1; body; one"},
		{"a.test/a -> run('sees', in: request) then set($v, 'yes')", "body; body set; one"},
		{"a.test/a -> run('bad', in: request) then set($v, 'yes')", "body; body; one"},
		{"a.test/a -> run('sees-bad', in: request) then set($v, 'yes')", "body; body; one"},
		{"a.test/a -> run('sees-bad', in: response) then set($v, 'yes')", "body; body; one"},
		{"a.test/a -> run('sees-none', in: request) then set($v, 'yes')", "body; body; one"},
		{"a.test/a -> run('off', in: request) then set($v, 'yes')", "body; body; one"},
		{"a.test/a -> run('bad', in: request) then run('adds', in: request) then set($v, 'yes')", "body; body; one"},
		{"a.test/a -> run('bad', in: request) then run('adds', in: response) then set($v, 'yes')", "body; body; one"},
		{"a.test/a -> run('ok', in: request) then run('bad', in: response) then set($v, 'yes')", "body; body; one"},
		{"a.test/a -> run('bad', in: response) then set_header('X-A', '1', in: response)", "body; body; one"},
		{"a.test/a -> run('stop', in: request) then set($v, 'yes')", "blocked; body; one"},
		{"a.test/a -> run('stop', in: response) then set($v, 'yes')", "answer blocked; body; one"},
		{"a.test/a -> run('fakes', in: request) then set($v, 'yes')", "body; body set; one"},
		{"a.test/ws -> run('ok', in: request) then replace('one', 'two', in: messages)", "body; body; two"},
		{"a.test/ws -> run('bad', in: request) then replace('one', 'two', in: messages)", "body; body; one"},
	} {
		if got := says(x.rules); got != x.want {
			t.Errorf("%s:\n %s, want\n %s", x.rules, got, x.want)
		}
	}
}
