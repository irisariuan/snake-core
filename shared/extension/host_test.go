package extension

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The test program is the process of the extensions too.
func TestMain(m *testing.M) {
	switch os.Getenv("SNAKE_TEST_WORKER") {
	case "":
		os.Exit(m.Run())
	case "serve":
		if Serve(os.Stdin, os.Stdout, Phone) != nil {
			os.Exit(1)
		}
	case "hang":
		select {}
	case "noise":
		os.Stdout.Write(bytes.Repeat([]byte{0xff}, 1000))
		io.Copy(io.Discard, os.Stdin)
	}
}

func worker(t *testing.T, how string, started *atomic.Int32) func() (Worker, error) {
	return func() (Worker, error) {
		started.Add(1)
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "SNAKE_TEST_WORKER="+how)
		in, err := c.StdinPipe()
		if err != nil {
			return Worker{}, err
		}
		out, err := c.StdoutPipe()
		if err != nil {
			return Worker{}, err
		}
		if err := c.Start(); err != nil {
			return Worker{}, err
		}
		return Worker{In: in, Out: out, Kill: func() { c.Process.Kill(); c.Wait() }}, nil
	}
}

// both runs a test with each engine.
func both(t *testing.T, f func(t *testing.T, e Engine)) {
	t.Run("local", func(t *testing.T) {
		e := NewLocal(Phone)
		defer e.Close()
		f(t, e)
	})
	t.Run("process", func(t *testing.T) {
		var n atomic.Int32
		e := NewProcess(Phone, worker(t, "serve", &n))
		defer e.Close()
		f(t, e)
	})
}

func TestHost(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		h := NewHost(e, Phone, nil)
		code := `
log("hello");
let n = 0;
function connection(c) { n++; return c.names[0] === "a.example" ? "work" : n === 2 }
function request(r) { r.url = r.url.replace("/old", "/new"); r.headers["x-a"] = ["1", "2"]; return r }
function answer(a) { a.body = a.body.toUpperCase(); return a }`
		h.Set([]Source{{"a", code, true}, {"b", code, false}})
		if v, err := h.Connection("a", Connection{Names: []string{"a.example"}}); err != nil || v.Word != "work" {
			t.Fatalf("%+v %v", v, err)
		}
		// The same settings again keep the script and what it holds.
		h.Set([]Source{{"a", code, true}, {"b", code, false}})
		if v, err := h.Connection("a", Connection{}); err != nil || !v.Yes {
			t.Errorf("%+v %v", v, err)
		}
		if _, err := h.Connection("b", Connection{}); KindOf(err) != NotAllowed {
			t.Errorf("%v", err)
		}
		if _, err := h.Connection("c", Connection{}); KindOf(err) != Missing {
			t.Errorf("%v", err)
		}
		body := "text\n"
		m := Message{URL: "https://a.example/old", Method: "GET", Headers: map[string][]string{"accept": {"x\xff"}}, Body: &body}
		c, err := h.Request("a", m)
		if err != nil || c.Message.URL != "https://a.example/new" || c.Message.Body != nil || len(c.Message.Headers["x-a"]) != 2 {
			t.Errorf("%+v %v", c, err)
		}
		if got := c.Message.Headers["accept"][0]; got != Clean(m).Headers["accept"][0] {
			t.Errorf("%q", got)
		}
		m.Status = 200
		if c, err := h.Answer("a", m); err != nil || *c.Message.Body != "TEXT\n" || c.Message.Status != 200 {
			t.Errorf("%+v %v", c, err)
		}
		if l := h.Log("a"); len(l) != 2 || l[0].Text != "hello" { // one for connections, one for messages
			t.Errorf("%+v", l)
		}
		// Taken back, it stops at once.
		h.Set([]Source{{"a", code, false}})
		if _, err := h.Connection("a", Connection{}); KindOf(err) != NotAllowed {
			t.Errorf("%v", err)
		}
		// Other code starts anew, without the old log.
		h.Set([]Source{{"a", "function connection() { return false }", true}})
		if v, err := h.Connection("a", Connection{Names: []string{"a.example"}}); err != nil || v != (Verdict{}) || len(h.Log("a")) != 0 {
			t.Errorf("%+v %v", v, err)
		}
	})
}

func TestTry(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		h := NewHost(e, Phone, nil)
		r := h.Check("log(1);\nfunction answer(a) {}")
		if r.Err != nil || len(r.Info.Functions) != 1 || r.Info.Functions[0] != OnAnswer || len(r.Log) != 1 {
			t.Errorf("%+v", r)
		}
		if r := h.Check("let a;\n}"); r.Err == nil || r.Err.Line != 2 {
			t.Errorf("%+v", r)
		}
		if r := h.TryConnection("function connection(c) { return c.port === 443 }", Connection{Port: 443}); !r.Connection.Yes {
			t.Errorf("%+v", r)
		}
		if r := h.TryConnection("function connection(c) { for(;;); }", Connection{}); r.Err == nil || r.Err.Kind != Time {
			t.Errorf("%+v", r.Err)
		}
		r = h.TryMessage(`function request(r) { return reply({body: "x"}) }`, OnRequest, Message{URL: "https://a.example/", Method: "GET"})
		if r.Err != nil || !r.Message.Reply || r.Message.Message.Status != 200 || *r.Message.Message.Body != "x" {
			t.Errorf("%+v", r)
		}
	})
}

// What a script may not change, and what would let it write into the stream.
func TestRefusedChanges(t *testing.T) {
	h := NewHost(NewLocal(Phone), Phone, nil)
	defer h.Close()
	for code, want := range map[string]string{
		`r.url = "https://b.example/"`:             "not its site",
		`r.url = "http://a.example/"`:              "not its site",
		`r.url = "https://x@a.example/"`:           "not its site",
		`r.url = "//b.example/"`:                   "not its site",
		`r.url = "https://a.example:444/"`:         "not its site",
		`r.method = "GET / HTTP/1.1\r\nx: y"`:      "method",
		`r.headers["x"] = "a\r\nb: c"`:             "line break",
		`r.headers["x\r\ny"] = "a"`:                "name of a header",
		`r.headers["x"] = ["a", "\0"]`:             "line break",
		`r.headers = [1]`:                          "headers must",
		`return reply({status: 101})`:              "status",
		`return reply({status: "x"})`:              "status",
		`return 5`:                                 "must return",
		`r.headers.x = "y".repeat(300000)`:         "too long",
		`return reply({body: "y".repeat(600000)})`: "too long",
	} {
		r := h.TryMessage("function request(r) {"+code+"}", OnRequest, Message{URL: "https://a.example/", Method: "GET"})
		if r.Err == nil || r.Err.Kind != Answer || !strings.Contains(r.Err.Message, want) {
			t.Errorf("%s: %+v", code, r.Err)
		}
	}
	// A body too long for it is not given, and stays as it is.
	long := strings.Repeat("x", Phone.Body+1)
	r := h.TryMessage(`function answer(a) { if (a.body !== null) throw 1 }`, OnAnswer, Message{Status: 200, Body: &long})
	if r.Err != nil || r.Message.Message.Body != nil {
		t.Errorf("%+v", r)
	}
}

func TestPause(t *testing.T) {
	var told []string
	h := NewHost(NewLocal(Phone), Phone, func(name string, problem error) { told = append(told, name+": "+problem.Error()) })
	defer h.Close()
	now := time.Now()
	h.now = func() time.Time { return now }
	h.Set([]Source{{"a", `function connection(c) { if (c.port === 1) throw new Error("no"); return true }
function request(r) {}`, true}})
	ask := func(port int) Kind {
		_, err := h.Connection("a", Connection{Port: port})
		return KindOf(err)
	}
	for i, c := range []struct {
		port int
		want Kind
	}{{1, Code}, {1, Code}, {2, ""}, {1, Code}, {1, Code}, {1, Code}, {2, Paused}} {
		if got := ask(c.port); got != c.want {
			t.Fatalf("%d: %q", i, got)
		}
	}
	if len(told) != 1 || !strings.Contains(told[0], "a: line 1: Error: no") || h.State("a").Paused != now.Add(pause) {
		t.Errorf("%v %+v", told, h.State("a"))
	}
	if _, err := h.Request("a", Message{URL: "https://a.example/", Method: "GET"}); err != nil {
		t.Errorf("its messages pause too: %v", err)
	}
	// After the pause one more failure is enough, and is not told again.
	now = now.Add(pause + time.Second)
	if a, b := ask(1), ask(2); a != Code || b != Paused || len(told) != 1 {
		t.Errorf("%q %q %v", a, b, told)
	}
	now = now.Add(pause + time.Second)
	if a := ask(2); a != "" || h.State("a") != (State{}) {
		t.Errorf("%q %+v", a, h.State("a"))
	}
}

// A slow message does not hold up connections, and many at once all get
// their answer.
func TestTogether(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		h := NewHost(e, Phone, nil)
		h.Set([]Source{{"a", `function connection(c) { return String(c.port) }
function request(r) { for(;;); }`, true}})
		if _, err := h.Connection("a", Connection{}); err != nil {
			t.Fatal(err)
		}
		slow := make(chan error)
		go func() {
			_, err := h.Request("a", Message{URL: "https://a.example/", Method: "GET"})
			slow <- err
		}()
		var wg sync.WaitGroup
		for i := range 50 {
			wg.Go(func() {
				v, err := h.Connection("a", Connection{Port: i})
				if err != nil || v.Word != string(encode(i)) {
					t.Errorf("%d: %+v %v", i, v, err)
				}
			})
		}
		wg.Wait()
		if err := <-slow; KindOf(err) != Time {
			t.Errorf("%v", err)
		}
	})
}

// A process that hangs, talks nonsense or cannot start costs answers and
// nothing else.
func TestBadProcess(t *testing.T) {
	var n atomic.Int32
	noise := NewProcess(Phone, worker(t, "noise", &n))
	defer noise.Close()
	for range 2 {
		if r := noise.ask(job{Name: "a", question: connectionQuestion(Connection{})}); r.Err == nil || r.Err.Kind != Stopped {
			t.Errorf("%+v", r.Err)
		}
	}
	if n.Load() != 2 {
		t.Errorf("started %d times", n.Load())
	}

	n.Store(0)
	hang := NewProcess(Phone, worker(t, "hang", &n))
	defer hang.Close()
	big := strings.Repeat("x", Phone.Body) // more than a pipe holds
	start := time.Now()
	if r := hang.ask(job{Name: "a", question: question{Function: OnConnection, Body: &big}}); r.Err == nil || r.Err.Kind != Busy || time.Since(start) > time.Second {
		t.Errorf("%+v after %v", r.Err, time.Since(start))
	}
	for end := time.Now().Add(20 * time.Second); hang.live.ended() == false; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("goes on")
		}
	}

	tries := 0
	none := NewProcess(Phone, func() (Worker, error) { tries++; return Worker{}, errors.New("no") })
	for range 5 {
		if r := none.ask(job{}); r.Err == nil || r.Err.Kind != Stopped {
			t.Errorf("%+v", r.Err)
		}
	}
	if tries != 1 {
		t.Errorf("tried %d times", tries)
	}
}

func TestCheckName(t *testing.T) {
	for name, ok := range map[string]bool{"work-hours": true, "Größe_2": true, "工作": true, "": false, "a;b": false,
		"a b": false, "-a": false, "a:b": false, "a]": false, strings.Repeat("a", 65): false} {
		if err := CheckName(name); (err == nil) != ok {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func BenchmarkProcess(b *testing.B) {
	var n atomic.Int32
	h := NewHost(NewProcess(Phone, worker(nil, "serve", &n)), Phone, nil)
	defer h.Close()
	h.Set([]Source{{"a", `function connection(c) { return c.port === 443 }`, true}})
	for b.Loop() {
		if _, err := h.Connection("a", Connection{Names: []string{"a.example"}, Port: 443}); err != nil {
			b.Fatal(err)
		}
	}
}
