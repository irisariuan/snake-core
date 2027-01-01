package extension

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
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
		limits := patient
		if os.Getenv("SNAKE_TEST_LIMITS") == "phone" {
			limits = Phone
		}
		if Serve(os.Stdin, os.Stdout, limits) != nil {
			os.Exit(1)
		}
	case "hang":
		select {}
	case "deaf":
		// Answers the first question before its body has come, and then
		// reads nothing more.
		var sizes [8]byte
		io.ReadFull(os.Stdin, sizes[:])
		io.CopyN(io.Discard, os.Stdin, int64(binary.BigEndian.Uint32(sizes[:])))
		writeFrame(os.Stdout, response{Question: 1, Head: []byte("{}")}, nil)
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
		e := NewLocal(patient)
		defer e.Close()
		f(t, e)
	})
	t.Run("process", func(t *testing.T) {
		var n atomic.Int32
		e := NewProcess(patient, worker(t, "serve", &n))
		defer e.Close()
		f(t, e)
	})
}

func TestHost(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		h := NewHost(e, roomy, nil)
		code := `
log("hello");
let n = 0;
function connection(c) { n++; return c.names[0] === "a.example" ? "work" : n === 2 }
function request(r) { r.url = r.url.replace("/old", "/new"); r.headers["x-a"] = ["1", "2"]; return r }
function answer(a) { a.body = a.body.toUpperCase(); return a }`
		h.Set([]Source{{Name: "a", Code: code, Allowed: true}, {Name: "b", Code: code, Allowed: false}})
		if v, err := h.Connection("a", Connection{Names: []string{"a.example"}}); err != nil || v.Word != "work" {
			t.Fatalf("%+v %v", v, err)
		}
		// The same settings again keep the script and what it holds.
		h.Set([]Source{{Name: "a", Code: code, Allowed: true}, {Name: "b", Code: code, Allowed: false}})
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
		h.Set([]Source{{Name: "a", Code: code, Allowed: false}})
		if _, err := h.Connection("a", Connection{}); KindOf(err) != NotAllowed {
			t.Errorf("%v", err)
		}
		// Other code starts anew, without the old log.
		h.Set([]Source{{Name: "a", Code: "function connection() { return false }", Allowed: true}})
		if v, err := h.Connection("a", Connection{Names: []string{"a.example"}}); err != nil || !reflect.DeepEqual(v, Verdict{}) || len(h.Log("a")) != 0 {
			t.Errorf("%+v %v", v, err)
		}
	})
}

func TestTry(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		h := NewHost(e, roomy, nil)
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
	h := NewHost(NewLocal(roomy), roomy, nil)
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
		`r.headers.host = "b.example"`:             "cannot change",
		`r.headers["content-length"] = "3"`:        "cannot change",
		`r.headers.Accept = "b"`:                   "twice",
		`r.url = "https://a.example/x HTTP/1.1"`:   "cannot be read",
		`r.method = "CONNECT"`:                     "method",
		`r.headers = [1]`:                          "headers must",
		`return reply({status: 101})`:              "status",
		`return reply({status: "x"})`:              "status",
		`return 5`:                                 "must return",
		`r.headers.x = "y".repeat(300000)`:         "too long",
		`return reply({body: "y".repeat(600000)})`: "too long",
	} {
		r := h.TryMessage("function request(r) {"+code+"}", OnRequest, Message{URL: "https://a.example/", Method: "GET",
			Headers: map[string][]string{"accept": {"a"}, "Host": {"a.example"}}})
		if r.Err == nil || r.Err.Kind != Answer || !strings.Contains(r.Err.Message, want) {
			t.Errorf("%s: %+v", code, r.Err)
		}
	}
	// Left out, they come back; in a reply they do not count.
	m := Message{URL: "https://a.example/", Method: "POST", Headers: map[string][]string{"host": {"a.example"}, "content-length": {"5"}, "accept": {"x"}}}
	if r := h.TryMessage(`function request(r) { r.headers = {"X-A": 1}; r.url += "ü" }`, OnRequest, m); r.Err != nil ||
		len(r.Message.Message.Headers) != 3 || r.Message.Message.Headers["x-a"] == nil || r.Message.Message.URL != "https://a.example/%C3%BC" {
		t.Errorf("%+v", r)
	}
	if r := h.TryMessage(`function request(r) { return reply({headers: r.headers}) }`, OnRequest, m); r.Err != nil || len(r.Message.Message.Headers) != 1 {
		t.Errorf("%+v", r)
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
	h := NewHost(NewLocal(roomy), roomy, func(name string, problem error) { told = append(told, name+": "+problem.Error()) })
	defer h.Close()
	now := time.Now()
	h.now = func() time.Time { return now }
	h.Set([]Source{{Name: "a", Code: `function connection(c) { if (c.port === 1) throw new Error("no"); return true }
function request(r) {}`, Allowed: true}})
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
		h := NewHost(e, roomy, nil)
		h.Set([]Source{{Name: "a", Code: `function connection(c) { return String(c.port) }
function request(r) { for(;;); }`, Allowed: true}})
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
	noise := NewProcess(roomy, worker(t, "noise", &n))
	defer noise.Close()
	for range 2 {
		if r := noise.ask(job{Once: true, question: connectionQuestion(Connection{})}); r.Err == nil || r.Err.Kind != Stopped {
			t.Errorf("%+v", r.Err)
		}
	}
	if n.Load() != 1 { // it never answered, so not again at once
		t.Errorf("started %d times", n.Load())
	}

	n.Store(0)
	hang := NewProcess(roomy, worker(t, "hang", &n))
	defer hang.Close()
	hang.open(1, "", access{})
	big := strings.Repeat("x", Phone.Body) // more than a pipe holds
	start := time.Now()
	if r := hang.ask(job{ID: 1, question: question{Function: OnConnection, Body: &big}}); r.Err == nil || r.Err.Kind != Busy || time.Since(start) > 3*time.Second {
		t.Errorf("%+v after %v", r.Err, time.Since(start))
	}
	alive := func() bool { hang.mu.Lock(); defer hang.mu.Unlock(); return hang.live != nil }
	for end := time.Now().Add(20 * time.Second); alive(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("goes on")
		}
	}

	n.Store(0)
	deaf := NewProcess(roomy, worker(t, "deaf", &n))
	defer deaf.Close()
	deaf.ask(job{Once: true, question: question{Function: OnConnection, Body: &big}})
	for end := time.Now().Add(20 * time.Second); n.Load() < 2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a process that reads nothing goes on")
		}
		deaf.ask(job{Once: true, question: question{Function: OnConnection}})
	}

	tries := 0
	none := NewProcess(roomy, func() (Worker, error) { tries++; return Worker{}, errors.New("no") })
	for range 5 {
		if r := none.ask(job{Once: true}); r.Err == nil || r.Err.Kind != Stopped {
			t.Errorf("%+v", r.Err)
		}
	}
	if tries != 1 {
		t.Errorf("tried %d times", tries)
	}
	// That is nobody's fault, and pauses nothing.
	h := NewHost(none, roomy, nil)
	h.Set([]Source{{Name: "a", Code: "", Allowed: true}, {Name: "a", Code: "", Allowed: true}})
	for range 5 {
		none.failed = time.Time{} // it tries again
		if _, err := h.Connection("a", Connection{}); KindOf(err) != Stopped {
			t.Errorf("%v", err)
		}
	}
}

// Code that hangs before its first answer, wherever, pauses like any other.
func TestHangingStart(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		for i, code := range []string{"for(;;);", "function connection() { for(;;); }"} {
			var told atomic.Int32
			h := NewHost(e, roomy, func(string, error) { told.Add(1) })
			h.last = uint64(i) * 100 // one engine for both
			h.Set([]Source{{Name: "a", Code: code, Allowed: true}})
			for range 3 {
				if _, err := h.Connection("a", Connection{}); KindOf(err) != Time {
					t.Errorf("%q: %v", code, err)
				}
			}
			if _, err := h.Connection("a", Connection{}); KindOf(err) != Paused || told.Load() != 1 {
				t.Errorf("%q: %v, told %d", code, err, told.Load())
			}
			h.Set(nil)
		}
	})
}

// Settings that change under questions never bring old code back.
func TestSetMeanwhile(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		h := NewHost(e, roomy, nil)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
						h.Connection("a", Connection{})
					}
				}
			})
		}
		for i := range 200 {
			want := string(encode(i))
			h.Set([]Source{{Name: "a", Code: "let n = 0; function connection() { return '" + want + "' }", Allowed: true}})
			if v, err := h.Connection("a", Connection{}); err != nil || v.Word != want {
				t.Errorf("%d: %+v %v", i, v, err)
			}
		}
		h.Set(nil)
		if _, err := h.Connection("a", Connection{}); KindOf(err) != Missing {
			t.Errorf("%v", err)
		}
		close(stop)
		wg.Wait()
		if l, ok := e.(*Local); ok && len(l.all) != 0 {
			t.Errorf("%d are left", len(l.all))
		}
	})
}

// One end of the process counts once for each extension.
func TestDeathCountsOnce(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	k, one := &known{}, &health{}
	for range 5 {
		h.count(k, OnRequest, one, reply{death: 7}, crashed())
	}
	if one.failed != 1 {
		t.Errorf("%d", one.failed)
	}
	h.count(k, OnRequest, one, reply{death: 8}, crashed())
	if one.failed != 2 {
		t.Errorf("%d", one.failed)
	}
}

// The headers of a site do not make an extension fail.
func TestLargeHeaders(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		h := NewHost(e, roomy, nil)
		h.Set([]Source{{Name: "a", Code: "function answer(a) {}", Allowed: true}})
		ask := func(n int) Kind {
			_, err := h.Answer("a", Message{Status: 200, Headers: map[string][]string{"x": {strings.Repeat("<", n)}}})
			return KindOf(err)
		}
		for range 4 {
			if k := ask(600000); k != Large {
				t.Errorf("%q", k)
			}
		}
		if r := h.TryMessage("function answer(a) {}", OnAnswer, Message{Status: 200, Headers: map[string][]string{"x": {strings.Repeat("<", 600000)}}}); r.Err == nil || r.Err.Kind != Large {
			t.Errorf("%+v", r.Err)
		}
		if k := ask(20000); k != "" {
			t.Errorf("%q", k)
		}
	})
}

// What a process that a script took over says about messages.
func TestTakenOver(t *testing.T) {
	x := "x"
	m := Message{URL: "https://a.example/", Method: "GET"}
	for _, r := range []reply{
		{Head: []byte(`{"message":{"url":"https://a.example/","method":"GET"}}`), Body: &x}, // a body for one that was not given
		{Head: []byte(`{"message":{}}`)},
		{Head: []byte(`{`)},
		{Head: append([]byte(`{"same":true}`), make([]byte, headLimit)...)},
	} {
		if _, err := readChange(OnRequest, m, r); err == nil {
			t.Errorf("%.80s", r.Head)
		}
	}
	if _, err := readChange(OnAnswer, m, reply{Head: []byte(`{"reply":true,"message":{"status":200}}`), Body: &x}); err == nil {
		t.Error("a reply to an answer")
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
	h := NewHost(NewProcess(roomy, worker(nil, "serve", &n)), roomy, nil)
	defer h.Close()
	h.Set([]Source{{Name: "a", Code: `function connection(c) { return c.port === 443 }`, Allowed: true}})
	for b.Loop() {
		if _, err := h.Connection("a", Connection{Names: []string{"a.example"}, Port: 443}); err != nil {
			b.Fatal(err)
		}
	}
}
