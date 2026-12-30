package extension

import (
	"encoding/json"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// roomy are the limits of a phone with more time, for busy computers and the
// race detector.
var roomy = func() Limits {
	l := Phone
	l.Connection, l.Message, l.Start = 300*time.Millisecond, time.Second, 500*time.Millisecond
	return l
}()

// patient is roomy where a test is not about time and does much at once: with
// the race detector that took over 500 ms on GitHub.
var patient = func() Limits {
	l := roomy
	l.Connection, l.Message, l.Start = time.Second, 2*time.Second, 2*time.Second
	return l
}()

func mustLoad(t *testing.T, code string, l Limits) *script {
	t.Helper()
	s, _, err := load(code, l, nothing{}, access{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(s.close)
	return s
}

func askConn(s *script, c Connection) reply {
	if c.Names == nil {
		c.Names = []string{}
	}
	head, _ := json.Marshal(c)
	return s.ask(question{Function: OnConnection, Head: head})
}

func TestConnection(t *testing.T) {
	for _, c := range []struct{ body, want, wrong string }{
		{`return c.names.some(n => n.endsWith(".corp.example")) && c.hour === 9`, `{"yes":true}`, ""},
		{`return false`, `{}`, ""},
		{``, `{}`, ""},
		{`return "block"`, `{"block":true}`, ""},
		{`return "work"`, `{"word":"work"}`, ""},
		{`return c.port`, "", "connection must return"},
		{`return Promise.resolve(true)`, "", "async"},
		{`return {}`, "", "connection must return"},
	} {
		s := mustLoad(t, "function connection(c) {"+c.body+"}", roomy)
		r := askConn(s, Connection{Names: []string{"a.corp.example"}, Port: 443, Hour: 9})
		if c.wrong != "" {
			if r.Err == nil || r.Err.Kind != Answer || !strings.Contains(r.Err.Message, c.wrong) {
				t.Errorf("%q: %+v", c.body, r.Err)
			}
			continue
		}
		if r.Err != nil || string(r.Head) != c.want {
			t.Errorf("%q: %s %v", c.body, r.Head, r.Err)
		}
	}
	// Also as a constant, and next to a changed built-in function.
	s := mustLoad(t, `const connection = c => true; JSON.parse = null; eval = null; String.prototype.split = null`, roomy)
	if r := askConn(s, Connection{}); string(r.Head) != `{"yes":true}` {
		t.Errorf("%s %v", r.Head, r.Err)
	}
}

func askMessage(s *script, f string, m Message, body *string) (given, reply) {
	head, _ := json.Marshal(m)
	r := s.ask(question{Function: f, Head: head, Body: body})
	var g given
	json.Unmarshal(r.Head, &g)
	return g, r
}

func TestMessage(t *testing.T) {
	m := Message{URL: "https://a.example/x?q=1", Method: "GET", Status: 200,
		Headers: map[string][]string{"accept": {"a"}, "set-cookie": {"a=1", "b=2"}, "__proto__": {"x"}}}
	body := `{"items":[{"sponsored":true},{"name":"ü"}],"nul":"\u0000"}` + "\x00é"

	s := mustLoad(t, `
function answer(a) {
  if (a.headers["set-cookie"].length !== 2 || a.headers.accept !== "a" || a.status !== 200) throw new Error("headers");
  a.body = a.body.replace("sponsored", "x");
  a.headers["x-new"] = 5;
  delete a.headers.accept;
}
function request(r) {
  if (r.url.includes("same")) return r;
  if (r.url.includes("block")) return "block";
  if (r.url.includes("empty")) { r.body = null; return r; }
  if (r.url.includes("text")) { r.body = {}; return r; }
  return reply({status: 404, headers: {"content-type": "text/plain"}, body: "gone"});
}`, roomy)
	g, r := askMessage(s, OnAnswer, m, &body)
	if r.Err != nil || r.Body == nil || *r.Body != strings.Replace(body, "sponsored", "x", 1) {
		t.Fatalf("%v %v", r.Err, r.Body)
	}
	if h := g.Message.Headers; h["x-new"][0] != "5" || h["accept"] != nil || len(h["set-cookie"]) != 2 {
		t.Errorf("headers %v", h)
	}
	// A body that the script did not get cannot be changed.
	if _, r := askMessage(s, OnAnswer, m, nil); r.Err == nil {
		t.Error("changed a body it did not get")
	}
	ask := func(word string, body *string) (given, reply) {
		m := m
		m.URL = "https://a.example/" + word
		return askMessage(s, OnRequest, m, body)
	}
	if g, r := ask("same", &body); r.Err != nil || !g.Same || r.Body != nil {
		t.Errorf("same: %+v %+v", g, r)
	}
	if g, r := ask("same", nil); r.Err != nil || !g.Same || r.Body != nil {
		t.Errorf("same without a body: %+v %+v", g, r)
	}
	if g, r := ask("block", &body); r.Err != nil || !g.Block {
		t.Errorf("block: %+v %+v", g, r)
	}
	if g, r := ask("empty", &body); r.Err != nil || g.Same || r.Body == nil || *r.Body != "" {
		t.Errorf("empty: %+v %+v", g, r)
	}
	if _, r := ask("text", &body); r.Err == nil || !strings.Contains(r.Err.Message, "JSON.stringify") {
		t.Errorf("text: %+v", r)
	}
	if g, r := ask("reply", nil); r.Err != nil || !g.Reply || g.Message.Status != 404 || *r.Body != "gone" {
		t.Errorf("reply: %+v %+v", g, r)
	}
}

func TestLargeBody(t *testing.T) {
	for name, l := range map[string]Limits{"phone": Phone, "computer": Computer} {
		item := `{"name":"item","sponsored":false,"text":"some words in it"},`
		body := `{"items":[` + strings.Repeat(item, l.Body/len(item)-1) + `{"sponsored":true}]}`
		s := mustLoad(t, `function answer(a) {
  const d = JSON.parse(a.body); d.items = d.items.filter(i => !i.sponsored); a.body = JSON.stringify(d); return a }`, l)
		// The time is not what this looks at: race detector, busy computers.
		s.limits.Message = 10 * time.Second
		for range 3 {
			_, r := askMessage(s, OnAnswer, Message{Headers: map[string][]string{}}, &body)
			if r.Err != nil {
				t.Errorf("%s: %d bytes: %v", name, len(body), r.Err)
				break
			}
		}
	}
}

func TestErrors(t *testing.T) {
	for _, c := range []struct {
		code string
		kind Kind
		line int
		says string
	}{
		{"let a = 1;\nfunction f( {\n}\n", Code, 4, "SyntaxError"},
		{"let a = 1;\n\nnull.x", Code, 3, "TypeError"},
		{"await 1", Code, 1, "SyntaxError"},
		{"import x from 'y'", Code, 1, "SyntaxError"},
		{"notes.set('a', 'x'.repeat(65536))", Code, 1, "64 KB"},
		{"\nthrow 5", Code, 0, "5"},
		{"throw new Error('x'.repeat(5000))", Code, 1, "..."},
		{"let a=[]; for(;;) a.push('x'.repeat(1000)+a.length)", Memory, 0, "memory"},
		{"for(;;);", Time, 0, "500 ms"},
		{"new RegExp('a'.repeat(20000))", Code, 1, "longer than 16 KB"},
		{"let t = Date.now(); while (Date.now()-t < 400); Object.defineProperty(globalThis, 'connection', {get(){for(;;);}})", Time, 0, "500 ms"},
		{"\xff", Code, 0, "not text"},
		{strings.Repeat(" ", CodeLimit+1), Code, 0, "too long"},
	} {
		l := roomy
		if c.kind == Memory {
			l.Start = 20 * time.Second
		}
		_, _, err := load(c.code, l, nothing{}, access{})
		if err == nil || err.Kind != c.kind || err.Line != c.line || !strings.Contains(err.Message, c.says) || len(err.Message) > 510 {
			t.Errorf("%.40q: %+v", c.code, err)
		}
	}
	s := mustLoad(t, "function connection(c) {\n  return c.names.lenght.x;\n}", roomy)
	r := askConn(s, Connection{})
	if r.Err == nil || r.Err.Line != 2 {
		t.Errorf("%+v", r.Err)
	}
	if r := s.ask(question{Function: OnRequest, Head: []byte("{}")}); r.Err == nil || r.Err.Kind != Code {
		t.Errorf("%+v", r.Err)
	}
}

func TestNotesAndLog(t *testing.T) {
	s, log, err := load(`log("loaded");
function connection(c) {
  const n = +(notes.get("n") ?? 0) + 1;
  notes.set("n", n);
  if (n === 3) { notes.set("n", null); return notes.get("n") === undefined; }
  log("n", n, {a: [1]}, null, "x".repeat(600));
  if (n === 2) { for (let i = 0; i < 200; i++) log(i); throw new Error("no"); }
}`, roomy, nothing{}, access{})
	if err != nil || len(log) != 1 || log[0] != "loaded" {
		t.Fatalf("%v %v", log, err)
	}
	defer s.close()
	r := askConn(s, Connection{})
	if len(r.Log) != 1 || !strings.HasPrefix(r.Log[0], `n 1 {"a":[1]} null xxx`) || len(r.Log[0]) != 503 {
		t.Errorf("%v", r.Log)
	}
	if r = askConn(s, Connection{}); r.Err == nil || len(r.Log) != 101 {
		t.Errorf("%v %d", r.Err, len(r.Log))
	}
	if r = askConn(s, Connection{}); string(r.Head) != `{"yes":true}` || len(r.Log) != 0 {
		t.Errorf("%s %v", r.Head, r.Log)
	}
}

// hostile is code that tries to go on for ever or to take all memory, each
// in its own way. Without the changes in third_party/libquickjs many of
// them do not end, or end much too late.
var hostile = strings.Split(strings.TrimSpace(`
for(;;);
"a".repeat(3e6).indexOf("a".repeat(1.5e6)+"b")
for(;;) "a".repeat(3e6).lastIndexOf("b"+"a".repeat(1.5e6))
"a".repeat(1e6).includes("a".repeat(5e5)+"b")
"a".repeat(1e6).split("a".repeat(5e5)+"b").length
"a".repeat(1e6).replaceAll("a".repeat(5e5)+"b","").length
let x=3n; for(;;) x=x*x
let x=(2n**65000n-1n); for(;;) x.toString()
let x="9".repeat(19000); for(;;) BigInt(x)
let s="\u0001".repeat(1e6); for(;;) JSON.stringify(s)
let s="ab".repeat(1e6); for(;;) s.normalize("NFD")
let a="x".repeat(3e6), b="x".repeat(3e6); for(;;) a===b
let a="x".repeat(3e6)+"y", b="x".repeat(3e6)+"z"; for(;;) a<b
let a="x".repeat(3e6), o={}; for(;;) o[a+1]
let a=" ".repeat(3e6); for(;;) +a
let a=new Array(5e5).fill(1); for(;;) [...a]
let x=2n**32000n-1n; for(;;) x*x%7n
let a=[]; a.length=4e9; a.indexOf(1)
let a={length:2**53-1}; Array.prototype.indexOf.call(a,1)
let a={length:2**53-1}; Array.prototype.join.call(a,"")
new Array(2**32-1).join("")
Array.prototype.fill.call({length:2**53-1},0)
Array.prototype.lastIndexOf.call({length:2**53-1},1)
let u=new Uint8Array(3e6); let n=0; for(let i=0;i<1e5;i++) n+=u.indexOf(1); n
/(x+x+)+y/.test("x".repeat(60))
let s=new Map(); for(let i=0;;i++) s.set(i,i)
let o={}; o.toJSON=()=>o; JSON.stringify(o); for(;;);
let a=[1]; a=new Proxy(a,{get:(t,k)=>k==="length"?2**53-1:1}); [].concat(a).length
let o=Object.create(new Uint8Array(1),{length:{value:2**53-1}}); Array.prototype.fill.call(o,0); 1
let a=[]; a.length=4e9; new Set(a).size
let a=[]; a.length=4e9; a.reverse(); 1
let a=[]; a.length=4e9; a.flat(); 1
let a=[]; a.length=4e9; a.splice(1,0,1); 1
let a=[]; a.length=4e9; a.copyWithin(0,5); 1
let s="a".repeat(2e6); let n=0; for(;;) n+=s.split("").length
/(a*)*b/.exec("a".repeat(3e5))
"a".repeat(3e5).replace(/a*b/g,"")
Object.keys(new Proxy({}, {ownKeys:()=>({length:2**32-1})}))
let a=[]; a.length=4e9; a.includes(1)
let a=[]; a.length=4e9; a.findLast(x=>0); 1
Array.from({length:2**53-1}).length
let a=[]; a.length=4e9; a.values().drop(4e9).next(); 1
let a=[]; a.length=4e9; a.slice(1).length
let a=[]; a.length=4e9; a.unshift(1); 1
let a=[]; a.length=4e9; JSON.stringify(a).length
function f(){ try { f() } finally { f() } } f()
for(;;) try { for(;;); } catch {} finally { for(;;); }
class A { static #x = (() => { for(;;); })() }
let g=function*(){for(;;) yield 1}(); [...g]
let a="x"; for(;;) a+=a
let a=[]; for(;;) a=[a,a]
new ArrayBuffer(2**40); for(;;);
String.raw({raw:{length:2**53-1}})
async function f(){for(;;);} for(;;) f()
for(;;) new Promise(()=>{for(;;);})
for(;;) Promise.try(()=>{for(;;);})
for(;;) Promise.all({get [Symbol.iterator](){for(;;);}})
let g=async function*(){for(;;);}; for(;;) g().next()
for(;;) import({toString(){for(;;);}})
let it={[Symbol.iterator]:()=>({next:()=>({value:1}),get return(){for(;;);}})}; for(;;) try { new Map(it) } catch {}
let s="a".repeat(1e6), a=[]; for(let i=0;i<20000;i++) a.push(s+i); for(;;) a.sort()
let s="{"; for(let i=0;i<9e4;i++) s+='"k'+i+'":1,'; s+='"z":1}'; for(;;) JSON.parse(s)
let s=""; for(let i=0;i<3e4;i++) s+="let a"+i+";"; for(;;) eval(s)
let p='['; for(let i=0;i<5000;i++) p+=String.fromCharCode(3e4+2*i); p+=']'; for(;;) new RegExp(p,'iu')
for(;;) try { new RegExp('\\k<a>'.repeat(3000)+'(?<a>x)') } catch {}
for(;;) eval('(a=>'.repeat(60)+'1+'.repeat(150000)+'1'+')'.repeat(60))
for(;;) eval('('.repeat(60)+'1+'.repeat(150000)+'1'+')'.repeat(60))
let s="class A {"; for(let i=0;i<30000;i++) s+="#a"+i+";"; for(;;) eval(s+"}")
let s="\u0315\u0300".repeat(1.3e5); for(;;) s.normalize("NFC")
let s="\u0315\u0300".repeat(1.3e5); for(;;) s.localeCompare("x")
`), "\n")

// TestStops: every hostile code ends soon after its time and within its
// memory, or fails by itself.
func TestStops(t *testing.T) {
	t.Parallel()
	l := Computer
	l.Start = 50 * time.Millisecond
	for _, code := range hostile {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			done := make(chan struct{})
			start := time.Now()
			var err *Error
			go func() {
				defer close(done)
				var s *script
				if s, _, err = load(code, l, nothing{}, access{}); err == nil {
					s.close()
				}
			}()
			select {
			case <-done:
			case <-time.After(60 * time.Second):
				t.Fatalf("does not stop: %s", code)
			}
			if err == nil {
				t.Errorf("no error: %s", code)
			} else if err.Kind == Stopped {
				t.Errorf("crashed: %s", code)
			}
			// The race detector makes the engine about ten times slower.
			if d := time.Since(start); d > 30*time.Second {
				t.Errorf("%v: %s", d, code)
			}
		})
	}
}

// What a script finds around it has no way out.
func TestNothingAround(t *testing.T) {
	s := mustLoad(t, `
const names = ["std", "os", "bjson", "require", "process", "print", "console", "scriptArgs", "fetch", "XMLHttpRequest",
  "Worker", "WebAssembly", "Atomics", "SharedArrayBuffer", "setTimeout", "load", "loadScript", "evalScript"];
import("std").then(() => { globalThis.got = 1 }, () => {});
import("/etc/passwd").then(() => { globalThis.got = 1 }, () => {});
function connection() { return names.filter(n => typeof globalThis[n] !== "undefined").join() + (globalThis.got ?? "") }`, roomy)
	for range 2 {
		if r := askConn(s, Connection{}); r.Err != nil || string(r.Head) != "{}" {
			t.Errorf("%s %v", r.Head, r.Err)
		}
	}
}

// Text of a site must not hold up the script that reads it.
func TestCombiningMarks(t *testing.T) {
	s := mustLoad(t, `function answer(a) { a.body = a.body.normalize("NFC") + "e\u0301\u0323".normalize("NFC") }`, roomy)
	body := strings.Repeat("\u0315\u0300", Phone.Body/4)
	s.limits.Message = 10 * time.Second
	start := time.Now()
	_, r := askMessage(s, OnAnswer, Message{}, &body)
	if r.Err != nil || !strings.HasSuffix(*r.Body, "\u1eb9\u0301") {
		t.Fatalf("%v", r.Err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// What a script does to the built-in functions stays out of its log.
func TestLogOfHostile(t *testing.T) {
	s := mustLoad(t, `const big = new Array(700000);
function connection() { Array.prototype.toJSON = String.prototype.toJSON = () => big; log("a\0b"); return true }`, roomy)
	for range 3 {
		if r := askConn(s, Connection{}); r.Err != nil || len(r.Log) != 2 {
			t.Errorf("%v %d", r.Err, len(r.Log))
		}
	}
}

// Promises are not waited for, and do not pile up.
func TestPromises(t *testing.T) {
	s := mustLoad(t, `let n = 0; function connection(c) { Promise.resolve(1).then(() => n++); if (c.port) (async () => { await 1; for (;;); })(); return String(n) }`, roomy)
	s.limits.Connection = 5 * time.Second
	for i := range 3000 {
		if r := askConn(s, Connection{}); r.Err != nil || string(r.Head) != `{"word":"`+strconv.Itoa(i)+`"}` {
			t.Fatalf("%d: %s %v", i, r.Head, r.Err)
		}
	}
	s.limits.Connection = 50 * time.Millisecond
	if r := askConn(s, Connection{Port: 1}); r.Err == nil || r.Err.Kind != Time || r.Head != nil {
		t.Errorf("%+v", r)
	}
}

// A script that fills its memory and catches the error is still safe to call.
func TestFullMemory(t *testing.T) {
	s := mustLoad(t, `const held = [];
function fill() { for (let n = 65536; n > 0; n >>= 1) try { for (;;) held.push(new Uint8Array(n)) } catch {} }
function request(r) { fill(); return r }`, roomy)
	body := strings.Repeat("ä", 60_000)
	for range 5 {
		_, r := askMessage(s, OnRequest, Message{Headers: map[string][]string{"a": {"b"}}}, &body)
		if r.Err != nil && r.Err.Kind == Stopped {
			t.Fatalf("%+v", r.Err)
		}
		t.Logf("%+v", r.Err)
	}
}

func TestClosedGivesMemoryBack(t *testing.T) {
	// The engine's memory is not Go's: only the system can tell.
	size := func() int {
		runtime.GC()
		b, err := os.ReadFile("/proc/self/statm")
		if err != nil {
			t.Skip("only Linux tells the memory of a program")
		}
		n, _ := strconv.Atoi(strings.Fields(string(b))[1])
		return n * os.Getpagesize()
	}
	run := func(n int) {
		for range n {
			s, _, err := load(`const a = new Uint8Array(1e6).fill(1); function connection() { return true }`, roomy, nothing{}, access{})
			if err != nil {
				t.Fatal(err)
			}
			askConn(s, Connection{})
			s.close()
			load("throw new Error('no')", roomy, nothing{}, access{})
		}
	}
	run(20)
	before := size()
	run(100)
	if grown := size() - before; grown > 20<<20 {
		t.Errorf("grew by %d MB", grown>>20)
	}
}

func BenchmarkConnection(b *testing.B) {
	s, _, err := load(`function connection(c) { return c.names.some(n => n.endsWith(".corp.example")) && c.hour >= 9 }`, roomy, nothing{}, access{})
	if err != nil {
		b.Fatal(err)
	}
	defer s.close()
	for b.Loop() {
		askConn(s, Connection{Names: []string{"a.corp.example"}, Address: "192.0.2.1", Port: 443, Protocol: "tcp", Hour: 10})
	}
}

// Where there is no room even for what Snake puts around the code, that is an
// error and no more.
func TestNoRoomToStart(t *testing.T) {
	for _, memory := range []int{1 << 10, 50 << 10, 100 << 10, 150 << 10} {
		l := roomy
		l.Memory = memory
		s, _, err := load("function connection() {}", l, nothing{}, access{})
		if err == nil {
			s.close()
		}
		if out := runTests("", `test("a", () => {})`, l); out.Body == nil {
			t.Errorf("%d: %+v", memory, out)
		}
		if memory == 1<<10 && KindOf(err) != Stopped {
			t.Errorf("%d: %v", memory, err)
		}
	}
}
