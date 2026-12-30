package extension

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tested runs tests with each engine.
func tested(t *testing.T, code, tests string, look func(t *testing.T, out Tested)) {
	t.Helper()
	both(t, func(t *testing.T, e Engine) {
		look(t, NewHost(e, patient, nil).Test(code, tests))
	})
}

func passes(t *testing.T, code, tests string, want int) {
	t.Helper()
	tested(t, code, tests, func(t *testing.T, out Tested) {
		t.Helper()
		if out.Err != nil || len(out.Tests) != want {
			t.Errorf("%d tests, %v", len(out.Tests), out.Err)
		}
		for _, one := range out.Tests {
			if !one.Passed {
				t.Errorf("%s: line %d: %s", one.Name, one.Line, one.Message)
			}
		}
	})
}

func TestTestAnswers(t *testing.T) {
	passes(t, `
let n = 0;
function connection(c) {
  n++;
  if (c.names[0] === "bad.example") return "block";
  if (c.names[0] === "word.example") return "work";
  if (c.names[0] === "count.example") return n === 2;
  return c.hour >= 9 && c.port === 443 && c.protocol === "tcp" && c.apps.length === (c.app ? 1 : 0);
}
function request(r) {
  if (r.url.endsWith("/ads")) return "block";
  if (r.url.endsWith("/me")) return reply({ status: 201, headers: { "x-a": ["1", "2"] }, body: "{}" });
  if (r.url.endsWith("/bad")) r.headers.host = "other.example";
  if (r.url.endsWith("/null")) r.headers["x-null"] = String(r.body);
  delete r.headers["x-tracking"];
  r.headers["x-n"] = String(n);
}
function answer(a) { a.body = a.body.replace("old", "new"); log("answered", a.status); }`, `
test("connection", (x) => {
  equal(x.connection({ names: ["a.example"], hour: 10 }), true);
  equal(x.connection({ names: ["a.example"], hour: 8, app: "x" }), false);
  equal(x.connection(), true);
  equal(x.connection({ names: ["bad.example"] }), "block");
  equal(x.connection({ names: ["word.example"] }), "work");
});
test("each test gets it anew", (x) => {
  equal(x.connection({ names: ["count.example"] }), false);
  equal(x.connection({ names: ["count.example"] }), true);
  // Connections and messages have an engine each, as in real use.
  equal(x.request({ url: "https://a.example/" }).headers["x-n"], "0");
});
test("request", (x) => {
  equal(x.request({ url: "https://a.example/ads" }), "block");
  equal(x.request({ url: "https://a.example/me" }), { replied: true, url: "https://a.example/me", method: "GET", status: 201, headers: { "x-a": ["1", "2"] }, body: "{}" });
  equal(x.request({ url: "https://a.example/", headers: { "X-Tracking": 1, accept: "b" }, body: "c", method: "POST" }),
    { url: "https://a.example/", method: "POST", headers: { accept: "b", "x-n": "0" }, body: "c" });
  equal(x.request({ url: "https://a.example/null", body: null }).headers["x-null"], "null");
  throws(() => x.request({ url: "https://a.example/bad" }), "cannot change this header");
});
test("answer", (x) => {
  equal(x.answer({ url: "https://a.example/", body: "old" }).body, "new");
  equal(x.log, ["answered 200"]);
  throws(() => x.answer({ url: "https://a.example/", body: null }), "the extension, line 18");
});
test("mistakes", (x) => {
  throws(() => x.connection({ hours: 9 }), "nothing called \"hours\"");
  throws(() => x.connection({ hour: "9" }), "hour");
  throws(() => x.request({}), "url");
  throws(() => x.storage.get("a"), "does not ask");
  throws(() => x.message({ from: "a", text: "" }), "does not ask");
  throws(() => x.arrived({}), "does not ask");
  throws(() => x.downloaded({ name: "a" }), "does not ask");
  throws(() => x.close("network"), "does not ask");
  throws(() => test("inner", () => {}), "inside");
});`, 5)
}

func TestTestDoors(t *testing.T) {
	passes(t, `
// @storage
// @shared Ads icloud
// @download list https://example.com/list.txt every 6h
// @network api.example.com
// @message to sorter
// @message from reader
function downloaded(d) { storage.set("list", d.body); shared("ads").set("from", d.url) }
function connection(c) { return (storage.get("list") ?? "").split("\n").includes(c.names[0]) }
function message(m) {
  network.send({ url: "https://api.example.com/count", method: "POST", headers: { "x-from": m.from }, body: m.text, note: "count" });
  if (m.text === "twice") throw new Error("no");
}
function arrived(a) { if (a.error) log(a.note, a.error); else send("sorter", a.url + " " + a.status + " " + a.body) }`, `
test("a list", (x) => {
  equal(x.connection({ names: ["a.example"] }), false);
  x.downloaded({ name: "list", body: "a.example\nb.example" });
  equal(x.connection({ names: ["a.example"] }), true);
  equal(x.shared("ads").get("from"), "https://example.com/list.txt");
  equal(x.storage.names(), ["list"]);
});
test("values put there", (x) => {
  equal(x.storage.get("list"), undefined); // nothing of the test before
  x.storage.set("list", "c.example");
  equal(x.connection({ names: ["c.example"] }), true);
  x.storage.set("list");
  equal(x.connection({ names: ["c.example"] }), false);
});
test("requests and messages", (x) => {
  x.message({ from: "Reader", text: "hi" });
  equal(x.requests, [{ url: "https://api.example.com/count", method: "POST", headers: { "x-from": "Reader" }, body: "hi", note: "count" }]);
  x.arrived({ note: "count", body: "ok" });
  equal(x.sent, [{ to: "sorter", text: "https://api.example.com/count 200 ok" }]);
  x.arrived({ note: "count", error: "gone", body: null });
  equal(x.log, ["count gone"]);
  throws(() => x.arrived({ note: "other" }), "no request");
  throws(() => x.message({ from: "reader", text: "twice" }), "no");
  equal(x.requests.length, 1); // a call that fails sends nothing
  throws(() => x.message({ from: "other", text: "" }), "does not ask");
});
test("closed doors", (x) => {
  x.close("STORAGE");
  x.downloaded({ name: "list", body: "a.example" });
  equal(x.connection({ names: ["a.example"] }), false);
  equal(x.shared("ads").names(), ["from"]);
  x.close("network");
  x.message({ from: "reader", text: "hi" });
  equal(x.requests, []);
  x.close("message from Reader");
  x.close("shared ads");
  throws(() => x.message({ from: "reader", text: "" }), "closed");
});`, 4)
}

func TestTestFails(t *testing.T) {
	tested(t, `function connection(c) {
  if (c.names[0] === "loop") for (;;);
  if (c.names[0] === "throw") null.x;
  log("asked");
  return true }`, `log("reading");
test("wrong", (x) => {
  log("before", { a: 1 });
  equal(x.connection({}), false, "the answer");
});
test("thrown", (x) => {
  x.connection({ names: ["throw"] });
});
test("loops", (x) => {
  throws(() => x.connection({ names: ["loop"] }), "longer than");
  equal(x.connection({}), true); // it starts anew
});
test("endless", () => { for (;;); });
test("after it", (x) => { ok(x.connection({})) });
test("async", async () => {});
test("own mistake", () => {
  nothing();
});
test("memory", () => { const a = []; for (;;) a.push("x".repeat(1000) + a.length) });
test("last", () => {});`, func(t *testing.T, out Tested) {
		if out.Err != nil || strings.Join(out.Log, "|") != "reading" {
			t.Fatalf("%v %q", out.Err, out.Log)
		}
		want := []struct {
			line int
			part string
		}{{4, "the answer: expected false, got true"}, {7, "the extension, line 3:"}, {}, {0, "longer than"}, {}, {0, "async"}, {17, "nothing"}, {0, "memory"}, {}}
		if len(out.Tests) != len(want) {
			t.Fatalf("%+v", out.Tests)
		}
		for i, w := range want {
			if one := out.Tests[i]; one.Passed != (w.part == "") || !strings.Contains(one.Message, w.part) || strings.HasPrefix(one.Message, "Error") || w.line > 0 && one.Line != w.line {
				t.Errorf("%+v, want %+v", one, w)
			}
		}
		if l := strings.Join(out.Tests[0].Log, "|"); l != `before {"a":1}|asked` {
			t.Errorf("%q", l)
		}
	})
}

func TestTestDoesNotRun(t *testing.T) {
	for _, c := range []struct {
		code, tests, part string
		inCode            bool
		line              int
	}{
		{"function (", "test('a', () => {})", "", true, 1},
		{"\nthrow new Error('no')", "test('a', () => {})", "no", true, 2},
		{"// @storage twice", "test('a', () => {})", "icloud", true, 1},
		{"", "\ntest('a', () => {", "", false, 2},
		{"", "let a = 1;", "there is no test", false, 0},
		{"", "test('a')", "write it as", false, 1},
		{"", "for (let i = 0; i < 201; i++) test('a', () => {})", "more than 200", false, 0},
		{"", strings.Repeat(" ", TestsLimit+1), "too long", false, 0},
		{strings.Repeat(" ", CodeLimit+1), "", "too long", true, 0},
		{"", "\xff", "not text", false, 0},
		{"", "for (;;);", "longer than", false, 0},
	} {
		tested(t, c.code, c.tests, func(t *testing.T, out Tested) {
			if out.Err == nil || out.InCode != c.inCode || !strings.Contains(out.Err.Message, c.part) || out.Err.Line != c.line || out.Tests == nil {
				t.Errorf("%.30q %.30q: %+v %v", c.code, c.tests, out, out.Err)
			}
		})
	}
}

// Whatever tests write fits in a frame.
func TestTestTexts(t *testing.T) {
	tested(t, "", `for (let i = 0; i < 200; i++) test("\u0001".repeat(300), () => {
  for (let j = 0; j < 5; j++) log("\u0001".repeat(3000));
  throw new Error("\u0001".repeat(1000));
});`, func(t *testing.T, out Tested) {
		if out.Err != nil || len(out.Tests) != 200 || out.Tests[199].Passed || len(out.Tests[0].Log) != 5 {
			t.Errorf("%d %v", len(out.Tests), out.Err)
		}
	})
}

// All tests together have an end, and other questions go on meanwhile.
func TestTestTime(t *testing.T) {
	var n atomic.Int32
	e := NewProcess(roomy, worker(t, "serve", &n))
	defer e.Close()
	h := NewHost(e, roomy, nil)
	done := make(chan Tested)
	began := time.Now()
	go func() { done <- h.Test("", `for (let i = 0; i < 10; i++) test("a", () => { for (;;); })`) }()
	time.Sleep(200 * time.Millisecond)
	if r := h.Check("function connection() {}"); r.Err != nil || time.Since(began) > 3*time.Second {
		t.Errorf("%v after %v", r.Err, time.Since(began))
	}
	out := <-done
	if took := time.Since(began); out.Err != nil || len(out.Tests) != 10 || !strings.Contains(out.Tests[9].Message, "did not run") || took > runTime+2*time.Second {
		t.Errorf("%+v after %v", out, took)
	}
	if n.Load() != 1 {
		t.Error("the process was ended")
	}
}

func TestTestMistakes(t *testing.T) {
	tested(t, `
// @network a.example
function request(r) { r.headers["x-seen"] = Object.keys(r.headers).join() }
function arrived(a) { log(a.headers["content-type"]) }`, `
test("no function", () => { throws(5) });
test("no Map", () => { equal(new Map([[1, 2]]), new Map()) });
test("no Date", () => { equal([new Date(1)], [new Date(2)]) });
test("promise", () => { Promise.resolve().then(() => equal(1, 2)) });
test("left behind", async (x) => { await 0; for (;;); });
test("after it", () => {});
test("big", (x) => {
  x.request({ url: "https://a.example/", body: 1n });
});
test("headers", (x) => {
  equal(x.request({ url: "https://a.example/", headers: { a: undefined, b: null, c: 1 } }).headers["x-seen"], "c");
  x.arrived({ url: "https://a.example/", headers: { "Content-Type": "text/plain" } });
  equal(x.log, ["text/plain"]);
  throws(() => x.arrived({ url: "https://a.example/", body: null }), "error");
  equal({ __proto__: null, a: [1] }, { a: [1], b: undefined });
});`, func(t *testing.T, out Tested) {
		if out.Err != nil || len(out.Tests) != 8 {
			t.Fatalf("%+v %v", out, out.Err)
		}
		for i, w := range []struct {
			line int
			part string
		}{{2, "write it as"}, {3, "plain"}, {4, "plain"}, {0, "promises"}, {0, "async"}, {}, {9, ""}, {}} {
			one := out.Tests[i]
			if one.Passed != (w == struct {
				line int
				part string
			}{}) || !strings.Contains(one.Message, w.part) || one.Line != w.line {
				t.Errorf("%+v, want %+v", one, w)
			}
		}
	})
}

// What an extension sends and tests write has an end, so that the process that
// real extensions share goes on.
func TestTestMuch(t *testing.T) {
	var n atomic.Int32
	e := NewProcess(Phone, func() (Worker, error) {
		t.Setenv("SNAKE_TEST_LIMITS", "phone")
		return worker(t, "serve", &n)()
	})
	defer e.Close()
	h := NewHost(e, Phone, nil)
	out := h.Test(`
// @network a.example
// @message from a
function message() { for (let i = 0; i < 8; i++) network.send({ url: "https://a.example/", headers: { a: "<".repeat(16000) } }) }`,
		`test("much", (x) => { for (;;) { x.message({ from: "a", text: "" }); x.requests; } })`)
	if out.Err != nil || !strings.Contains(out.Tests[0].Message, "too much for one test") {
		t.Errorf("%+v %v", out, out.Err)
	}
	out = h.Test("", `for (let i = 0; i < 200; i++) test("\u0001".repeat(100), () => {
  if (i === 0) for (let j = 0; j < 9; j++) log("\u0001".repeat(1999));
  for (let j = 0; j < 200; j++) log("");
  throw new Error("\u0001".repeat(300));
})`)
	if out.Err != nil || len(out.Tests) != 200 {
		t.Errorf("%d %v", len(out.Tests), out.Err)
	}
	out = h.Test("", `test("chatty", () => { for (let i = 0; i < 200; i++) log("a".repeat(400)) });
test("second", () => { throw new Error("why") })`)
	if out.Err != nil || out.Tests[1].Name != "second" || out.Tests[1].Message != "why" {
		t.Errorf("logs took the room of names and messages: %+v %v", out.Tests, out.Err)
	}
	out = h.Test("", `for (let i = 0; i < 200; i++) test("a", () => equal("a".repeat(300), "b".repeat(300)))`)
	if out.Err != nil || len(out.Tests) != 200 || out.Tests[199].Message == "" {
		t.Errorf("earlier messages took the room of the last one: %+v %v", out.Tests, out.Err)
	}
	if n.Load() != 1 {
		t.Error("the process was ended")
	}
}

func TestTestBusy(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		h := NewHost(e, roomy, nil)
		done := make(chan Tested)
		go func() { done <- h.Test("", `test("a", () => { for (;;); })`) }()
		time.Sleep(700 * time.Millisecond)
		if out := h.Test("", `test("a", () => {})`); KindOf(out.Err) != Busy {
			t.Errorf("%+v", out)
		}
		if out := <-done; out.Err != nil {
			t.Error(out.Err)
		}
	})
}

func TestTestWebSocket(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	out := h.Test(`function websocket(m) {
  if (m.text === null) return m.sent ? undefined : "block";
  if (m.text === "number") m.text = 1; else if (m.text === "gone") delete m.text; else if (m.text === "word") return "x"; else m.text += "!";
}`, `
const url = "wss://a.example/";
test("a", (x) => {
  equal(x.websocket({ url, text: "a" }), { url, sent: false, text: "a!" });
  equal(x.websocket({ url, text: "gone" }).text, "");
  equal(x.websocket({ url, text: null, sent: true }).text, null);
  equal(x.websocket({ url, text: null }), "block");
  throws(() => x.websocket({ url, text: "number" }), "text must be text");
  throws(() => x.websocket({ url, text: "word" }), "websocket must return");
  throws(() => x.websocket({ text: "a" }), "url");
});`)
	if out.Err != nil || !out.Tests[0].Passed {
		t.Errorf("%+v %v", out.Tests, out.Err)
	}
	out = h.Test(`function websocket(m) { m.text = "new"; }`, `test("a", (x) => { throws(() => x.websocket({ url: "wss://a.example/", text: null }), "cannot be changed") })`)
	if !out.Tests[0].Passed {
		t.Errorf("%+v", out.Tests)
	}
}

// One that changes messages of WebSockets is one that changes pages.
func TestWebSocketKnows(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	text := "a"
	s := open("a", "// @storage\nfunction websocket(m) { m.text += storage.get('x') }")
	h.Set([]Source{s})
	if _, err := h.WebSocket("a", SocketMessage{Text: &text}); KindOf(err) != NotAllowed {
		t.Errorf("it writes what the person was not told of: %v", err)
	}
	s.Told = h.Knows("a")
	h.Set([]Source{s})
	if c, err := h.WebSocket("a", SocketMessage{Text: &text}); err != nil || c.Text == nil || !h.Marks()[pages][Mark{KnowsContents, "a"}] {
		t.Errorf("%+v %v %v", c, err, h.Marks())
	}
}

// Protobuf is a text that stands for it, beside the body or text that a script
// always had.
func TestTestProtobuf(t *testing.T) {
	passes(t, `
function request(r) {
	if (r.url.endsWith("old")) { if (r.body === null) return; r.body = JSON.parse(r.body).a; return; }
	if (r.url.endsWith("new")) return { url: r.url, method: r.method, headers: r.headers, body: r.body };
	if (r.url.endsWith("copy")) return reply({ ...r, status: 200, headers: {}, body: "{}" });
	if (r.url.endsWith("reply")) return reply({ protobuf: "1: 5" });
	if (r.url.endsWith("empty")) { r.protobuf = null; return; }
	if (r.url.endsWith("body")) { r.body = "a"; return; }
	if (r.protobuf === undefined) return reply({ protobuf: "1: 5" });
	r.protobuf = r.protobuf.replace("snake", "bird");
}
function answer(a) { a.protobuf = a.url.endsWith("number") ? 5 : "no such text"; }
function websocket(m) {
	if (m.sent) return { text: m.text };
	if (m.text === "old") m.text = "new";
	if (m.protobuf !== undefined) m.protobuf += "2: 6";
	if (m.text === "none") m.protobuf = "1: 5";
}`, `
const headers = { "content-type": "application/grpc" }, url = "https://a.test/";
test("body", (x) => {
	const r = x.request({ url, headers, protobuf: "1: \"snake\"\n" });
	equal([r.body, r.protobuf], [null, "1: \"bird\"\n"]);
	equal(x.request({ url: url + "old", headers, protobuf: "1: 5" }).protobuf, "1: 5");
	equal(x.request({ url: url + "old", body: "{\"a\":\"b\"}" }).body, "b");
	equal(x.request({ url: url + "new", headers, protobuf: "1: 5" }).protobuf, "1: 5");
	equal(x.request({ url: url + "copy", headers, protobuf: "1: 5" }).body, "{}");
	equal(x.request({ url: url + "empty", headers, protobuf: "1: 5" }).protobuf, "");
	const made = x.request({ url });
	equal([made.replied, made.body, made.protobuf], [true, null, "1: 5"]);
	throws(() => x.request({ url: url + "body", headers, protobuf: "1: 5" }), "this body cannot be changed");
	throws(() => x.answer({ url, headers, protobuf: "1: 5" }), "line 1 of the Protobuf body");
	throws(() => x.answer({ url: url + "number", headers, protobuf: "1: 5" }), "protobuf must be text");
	throws(() => x.answer({ url, body: "a" }), "there is no Protobuf to change here");
});
test("message", (x) => {
	const m = x.websocket({ url, protobuf: "1: 5\n" });
	equal([m.text, m.protobuf], [null, "1: 5\n2: 6"]);
	equal(x.websocket({ url, text: "old" }).text, "new");
	equal(x.websocket({ url, sent: true, protobuf: "1: 5" }).protobuf, "1: 5");
	throws(() => x.websocket({ url, text: "none" }), "there is no Protobuf to change here");
	throws(() => x.websocket({ url, protobuf: "a" }), "line 1 of the Protobuf body");
});`, 2)
}
