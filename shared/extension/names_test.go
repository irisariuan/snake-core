package extension

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
)

func TestDeclares(t *testing.T) {
	got, err := Declares("// @function over_limit(minutes: number = 60): boolean\r\n// @storage\n// @trigger lesson_done(subject: text)\n//@trigger begun()\nconst a = 1\n// @function late(): text")
	if err != nil || len(got) != 3 || got[0].Name != "over_limit" || got[0].Trigger || !got[1].Trigger || got[2].Name != "begun" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := Wishes("// @trigger answer(a: text)\n// @trigger timer"); err != nil {
		t.Error(err)
	}
	all, err := Wishes("// @function f(): text\n// @trigger lesson_done(subject: text)")
	if err != nil || len(all) != 1 || all[0].Door != "trigger lesson_done" || !strings.Contains(all[0].Text(false), "“lesson_done”") {
		t.Errorf("%+v %v", all, err)
	}
	many := func(line string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "// "+line+"\n", i)
		}
		return b.String()
	}
	for code, want := range map[string]string{
		"// @function":                                        "",
		"// @function f(a: text)":                             "",
		"// @function connection(): boolean":                  "by itself",
		"// @function log(): boolean":                         "already means",
		"// @function reply(): boolean":                       "already means",
		"// @function delete(): boolean":                      "already means",
		"// @function f(): text\n// @trigger f()":             "twice",
		many("@function f%d(): text", functionsMost+1):        "16 functions",
		many("@trigger f%d()", triggersMost+1):                "8 triggers",
		"// @storage\n// @trigger done(a: number)\nlet a = 1": "",
	} {
		_, err := Wishes(code)
		if err == nil || !strings.Contains(err.Error(), want) || err.Kind != Code || err.Line == 0 {
			t.Errorf("%s: %v", code, err)
		}
	}
	if _, err := Wishes(many("@function f%d(): text", functionsMost) + many("@trigger t%d()", triggersMost)); err != nil {
		t.Error(err)
	}
}

func letters(s string) Given { return &hiss.Value{Kind: hiss.Text, Text: s} }

func TestCall(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		code := `
// @function show(a: text[], b: number, c: time, d: duration, e: boolean, g: speed, f: site? = none): text
// @function over(minutes: number = 60): boolean
// @function most(minutes: number? = 60): boolean
// @function bad(how: text): number
// @function same(a: text): text
// @storage
let n = 0;
Array.prototype[Symbol.iterator] = null;
function connection(c) { n++; return false }
function show(c, ...all) { return JSON.stringify([c.names, c.port, arguments.length, all]) }
function over(c, minutes) { storage.set("n", "1"); return n > minutes }
function same(c, a) { return a }
function most(c, m) { return m === null }
function bad(c, how) {
  if (how === "fine") return 1;
  if (how === "text") return "1";
  if (how === "nan") return NaN;
  if (how === "async") return Promise.resolve(1);
  if (how === "throw") throw new Error("broken");
  if (how === "loop") for (;;);
}`
		code = strings.TrimLeft(code, "\n")
		code = strings.Replace(code, "function show(c, ...all) { return JSON.stringify([c.names, c.port, arguments.length, all]) }",
			"function show(c, a, b, d, e, f, i, g) { return JSON.stringify({ n: c.names, l: arguments.length, a, b, d, e, f, g, i }) }", 1)
		h.Set([]Source{open("Kids", code)})
		c := Connection{Names: []string{"a.example"}, Port: 443}
		num := func(k hiss.Kind, v float64) Given { return &hiss.Value{Kind: k, Num: v} }
		v, err := h.Call("kids", "show", c, []Given{letters("x"), num(hiss.Number, 1.5), num(hiss.Time, 1350), num(hiss.Long, 90), num(hiss.Bool, 1), num(hiss.Speed, 1e6), nil})
		if want := `{"n":["a.example"],"l":8,"a":"x","b":1.5,"d":"22:30","e":90000,"f":true,"g":null,"i":1000000}`; err != nil || v.Value.Kind != hiss.Text || v.Value.Text != want {
			t.Errorf("%+v %v", v, err)
		}
		// The same script as function connection.
		for range 3 {
			h.Connection("kids", c)
		}
		for m, want := range map[float64]float64{2: 1, 3: 0} {
			if v, err := h.Call("kids", "over", c, []Given{num(hiss.Number, m)}); err != nil || v.Value.Kind != hiss.Bool || v.Value.Num != want {
				t.Errorf("%v: %+v %v", m, v, err)
			}
		}
		// none is given, though the parameter has a default.
		if v, err := h.Call("kids", "most", c, []Given{nil}); err != nil || v.Value.Num != 1 {
			t.Errorf("%+v %v", v, err)
		}
		for how, want := range map[string]Kind{"text": Answer, "nan": Answer, "async": Answer, "throw": Code, "nothing": Answer, "loop": Time} {
			h.Call("kids", "bad", c, []Given{letters("fine")}) // several failures in a row pause it
			if v, err := h.Call("kids", "bad", c, []Given{letters(how)}); KindOf(err) != want || !reflect.DeepEqual(v, Called{}) {
				t.Errorf("%s: %+v %v", how, v, err)
			}
		}
		if _, err := h.Call("kids", "same", c, []Given{letters(strings.Repeat("a", answerText+1))}); KindOf(err) != Answer {
			t.Error(err)
		}
		if _, err := h.Call("kids", "same", c, []Given{letters(strings.Repeat("字", answerText))}); err != nil {
			t.Error(err)
		}
		if _, err := h.Call("kids", "same", c, []Given{letters(strings.Repeat("a", headLimit))}); KindOf(err) != Large || !strings.Contains(err.Error(), "more text") {
			t.Error(err)
		}
		// What does not fit the declaration.
		for _, args := range [][]Given{{}, {nil}, {num(hiss.Number, 1)}, {letters("a"), letters("b")}, {&hiss.Value{Kind: hiss.Text, List: []hiss.Value{}}}} {
			if _, err := h.Call("kids", "same", c, args); KindOf(err) != NoFunction {
				t.Errorf("%v: %v", args, err)
			}
		}
		if _, err := h.Call("kids", "connection", c, nil); KindOf(err) != NoFunction {
			t.Error(err)
		}
		if _, err := h.Call("other", "same", c, nil); KindOf(err) != Missing {
			t.Error(err)
		}
		h.Set([]Source{{Name: "Kids", Code: code}})
		if _, err := h.Call("kids", "same", c, []Given{letters("a")}); KindOf(err) != NotAllowed {
			t.Error(err)
		}
		// One that only watches answers nothing, and says so.
		s := open("Kids", code)
		s.Watch = true
		h.Set([]Source{s})
		if v, err := h.Call("kids", "same", c, []Given{letters("late")}); err != nil || !v.Watched || v.Value.Text != "" {
			t.Errorf("%+v %v", v, err)
		}
		if v, err := h.Call("kids", "gone", c, nil); err != nil || !v.Watched {
			t.Errorf("%+v %v", v, err)
		}
		if v, err := h.Call("kids", "same", c, nil); err != nil || !v.Watched {
			t.Errorf("%+v %v", v, err)
		}
		if !logged(h, "kids", "would answer same with \"late\"")() {
			t.Error(h.Log("kids"))
		}
	})
}

func TestMissingFunction(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		h := NewHost(e, roomy, nil)
		if r := h.Check("// @function late(): boolean\nlet a = 1"); r.Err == nil || !strings.Contains(r.Err.Message, "no function late") {
			t.Errorf("%+v", r)
		}
		r := h.Check("// @function late(): boolean\n// @trigger done()\nfunction late() { return true }")
		if r.Err != nil || len(r.Info.Functions) != 0 || len(r.Info.Wishes) != 1 {
			t.Errorf("%+v", r)
		}
	})
}

func TestStart(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		code := `// @trigger done(subject: text)
// @trigger begun()
// @function f(): boolean
function connection(c) {
  const n = c.names[0];
  if (n === "two") { start("done", "maths"); return start("begun") }
  if (n === "fails") { start("done"); throw new Error("x") }
  if (n === "answers wrong") { start("done"); return 5 }
  if (n === "long") start("done", "é".repeat(201));
  if (n === "lines") start("done", "a\nb");
  if (n === "turned") start("done", "a\u202eb");
  if (n === "five") for (let i = 0; i < 5; i++) start("done");
  if (n === "other") start("nothing");
  if (n === "one") start("done", "é".repeat(200));
}
function request(r) { start("done", "r") }
function answer(r) { start("done", "a") }
function websocket(r) { start("done", "w") }
function f() { start("done"); return true }`
		ask := func(n string) (Verdict, error) { return h.Connection("a", Connection{Names: []string{n}}) }
		h.Set([]Source{open("a", code)})
		v, err := ask("two")
		if want := []Start{{"done", "maths"}, {"begun", ""}}; err != nil || !v.Yes || !reflect.DeepEqual(v.Starts, want) {
			t.Errorf("%+v %v", v, err)
		}
		if v, err := ask("one"); err != nil || len(v.Starts) != 1 {
			t.Errorf("%+v %v", v, err)
		}
		for n, want := range map[string]string{"fails": "x", "answers wrong": "must return", "other": "@trigger nothing"} {
			ask("") // several failures in a row pause it
			if v, err := ask(n); err == nil || !strings.Contains(err.Error(), want) || v.Starts != nil {
				t.Errorf("%s: %+v %v", n, v, err)
			}
		}
		// What is too much is lost, and the rest of the call counts.
		for n, want := range map[string]int{"long": 0, "lines": 0, "turned": 0, "five": 4} {
			if v, err := ask(n); err != nil || len(v.Starts) != want {
				t.Errorf("%s: %+v %v", n, v, err)
			}
		}
		if !logged(h, "a", "200 letters at most")() || !logged(h, "a", "start 4 at most")() {
			t.Error(h.Log("a"))
		}
		said := 0
		for range 3 {
			ask("long")
		}
		for _, l := range h.Log("a") {
			if strings.Contains(l.Text, "200 letters at most") {
				said++
			}
		}
		if said != 1 {
			t.Error(h.Log("a"))
		}
		if _, err := h.Call("a", "f", Connection{}, nil); err == nil || !strings.Contains(err.Error(), "traffic of a device") {
			t.Error(err)
		}
		m := Message{URL: "https://a.example/", Method: "GET"}
		if c, err := h.Request("a", m); err != nil || !reflect.DeepEqual(c.Starts, []Start{{"done", "r"}}) {
			t.Errorf("%+v %v", c, err)
		}
		m.Status = 200
		if c, err := h.Answer("a", m); err != nil || !reflect.DeepEqual(c.Starts, []Start{{"done", "a"}}) {
			t.Errorf("%+v %v", c, err)
		}
		w := "x"
		if c, err := h.WebSocket("a", SocketMessage{URL: "https://a.example/", Text: &w}); err != nil || !reflect.DeepEqual(c.Starts, []Start{{"done", "w"}}) {
			t.Errorf("%+v %v", c, err)
		}
		// A look changes nothing.
		if v, err := h.Look("a", Connection{Names: []string{"two"}}); err != nil || v.Starts != nil {
			t.Errorf("%+v %v", v, err)
		}
		// 60 in a minute, with those above.
		n := 0
		for range 40 {
			v, _ := ask("two")
			n += len(v.Starts)
		}
		if n >= 60 || n < 50 || !logged(h, "a", "more than 60 triggers")() {
			t.Error(n, h.Log("a"))
		}
		// Its switch is off: start says so, and nothing starts.
		s := open("a", code)
		s.Open = []string{"trigger begun"}
		h.Set([]Source{{Name: "b", Code: "let a"}})
		h.Set([]Source{s})
		if v, err := ask("two"); err != nil || !reflect.DeepEqual(v.Starts, []Start{{"begun", ""}}) {
			t.Errorf("%+v %v", v, err)
		}
		s.Open, s.Watch = nil, true
		s.Open = open("a", code).Open
		h.Set([]Source{s})
		if v, err := ask("two"); err != nil || v.Starts != nil || !logged(h, "a", "would start the trigger done with \"maths\"")() {
			t.Errorf("%+v %v %v", v, err, h.Log("a"))
		}
	})
}

func TestTestingNames(t *testing.T) {
	code := `// @function over(minutes: number = 60, from: time? = none, long: duration = 1m): text
// @function most(minutes: number? = 60): boolean
// @trigger done(subject: text)
function most(c, minutes) { return minutes === null }
function over(c, minutes, from, long) { return [c.port, minutes, from, long].join() }
function connection(c) { start("done", c.names[0]) }`
	r := NewHost(NewLocal(patient), roomy, nil).Test(code, `
test("calls", (x) => {
  equal(x.call("over"), "443,60,,60000");
  equal(x.call("over", { port: 80 }, 5, "22:30", 1000), "80,5,22:30,1000");
  equal(x.call("over", {}, undefined, null, 2000), "443,60,,2000");
  throws(() => x.call("over", {}, null), "minutes cannot be this");
  throws(() => x.call("over", {}, "5"), "minutes cannot be this");
  throws(() => x.call("over", {}, 1, null, 1, 1), "takes 3 values");
  throws(() => x.call("connection"), "does not declare");
  equal(x.call("most", {}, null), true);
});
test("starts", (x) => {
  x.connection({ names: ["maths"] });
  equal(x.started, [{ trigger: "done", text: "maths" }]);
  x.close("trigger done");
  x.connection({ names: ["art"] });
  equal(x.started.length, 1);
});
test("says why one does not start", (x) => {
  x.connection({ names: ["a\nb"] });
  equal(x.started, []);
  ok(x.log.some((l) => l.includes("a trigger was not started")), x.log.join());
});`)
	if r.Err != nil || len(r.Tests) != 3 || !r.Tests[0].Passed || !r.Tests[1].Passed || !r.Tests[2].Passed {
		t.Errorf("%+v", r)
	}
}

func TestLearnDeclared(t *testing.T) {
	marks := func(code string) string {
		all, err := Declares(code)
		if err != nil {
			t.Fatal(err)
		}
		know := Learn([]Party{{Name: "a", Declares: all}, {Name: "b", Functions: []string{OnRequest}, Open: []Wish{{Kind: WishStorage}}}}, nil)["a"]
		var out []string
		for _, m := range know.Sorted() {
			out = append(out, fmt.Sprint(m.What, " ", m.From))
		}
		return strings.Join(out, ", ")
	}
	sites, contents := fmt.Sprint(KnowsSites, " a"), fmt.Sprint(KnowsContents, " a")
	for code, want := range map[string][]string{
		"// @trigger done(subject: text)":         nil,
		"// @function f(a: number): text":         {sites},
		"// @function f(a: text? = none): number": {sites, contents, fmt.Sprint(KnowsContents, " b")},
		"// @function f(a: site): number":         {sites, contents},
	} {
		got := marks(code)
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q, want %q", code, got, w)
			}
		}
		if len(want) < 2 && strings.Contains(got, contents) || want == nil && got != "" {
			t.Errorf("%s: %q", code, got)
		}
	}
	// What really happens counts as well.
	onBoth(t, func(t *testing.T, h *Host) {
		h.Set([]Source{open("a", "// @function f(a: text): boolean\nfunction f() { return true }")})
		if h.Knows("a") != nil && len(h.Knows("a")) != 0 {
			t.Error(h.Knows("a"))
		}
		if _, err := h.Call("a", "f", Connection{}, []Given{letters("x")}); err != nil {
			t.Error(err)
		}
		if k := h.Knows("a"); len(k) != 2 {
			t.Error(k)
		}
	})
}

// One function that fails each time is paused, while the others go on.
func TestCallPauses(t *testing.T) {
	both(t, func(t *testing.T, e Engine) {
		h := NewHost(e, roomy, nil)
		h.Set([]Source{open("a", "// @function bad(): text\n// @function good(): text\nfunction connection() { return true }\nfunction bad() { throw new Error('x') }\nfunction good() { return 'y' }")})
		ask := func(f string) Kind {
			if _, err := h.Call("a", f, Connection{}, nil); err != nil {
				return KindOf(err)
			}
			return ""
		}
		for range failures {
			if k := ask("bad"); k != Code {
				t.Error(k)
			}
			if k := ask("good"); k != "" {
				t.Error(k)
			}
			if _, err := h.Connection("a", Connection{}); err != nil {
				t.Error(err)
			}
		}
		if k := ask("bad"); k != Paused {
			t.Error(k)
		}
		if k := ask("good"); k != "" {
			t.Error(k)
		}
		if s := h.State("a"); s.Paused.IsZero() || !strings.Contains(s.Problem, "bad: ") {
			t.Errorf("%+v", s)
		}
	})
}

// A process that a script took over can send anything.
func TestNamesFromBadProcess(t *testing.T) {
	h := NewHost(NewLocal(patient), patient, nil)
	defer h.Close()
	s := open("a", "// @trigger done(a: text)\n// @trigger shut\nlet a")
	s.Open = []string{"trigger done"}
	h.Set([]Source{s})
	for _, all := range [][]Start{{{"shut", ""}}, {{"other", ""}}, {{"done", "a\nb"}}, {{"done", "\xff"}}, {{"done", strings.Repeat("a", startText+1)}}, slices.Repeat([]Start{{"done", ""}}, startsMost+1)} {
		if got := h.started("a", reply{Starts: all, Lost: -1}, false); got != nil {
			t.Errorf("%q: %q", all, got)
		}
	}
	for result, all := range map[string][]string{
		"boolean": {`{}`, `{"value":null}`, `{"value":1}`, `{"value":"true"}`, `[]`, ``},
		"number":  {`{}`, `{"value":null}`, `{"value":"1"}`, `{"value":1e999}`},
		"text":    {`{}`, `{"value":null}`, `{"value":1}`, `{"value":"` + strings.Repeat("a", answerText+1) + `"}`},
	} {
		d, _ := Declares("// @function f(): " + result)
		for _, head := range all {
			if v, err := readCalled(d[0], reply{Head: []byte(head)}); err == nil || v.Num != 0 || v.Text != "" {
				t.Errorf("%s %.40s: %+v", result, head, v)
			}
		}
	}
}

// The network closes until the person allows what a function can be told.
func TestFunctionShutsNetwork(t *testing.T) {
	h := NewHost(NewLocal(patient), patient, nil)
	defer h.Close()
	s := open("a", "// @network example.com\n// @function f(a: text): boolean\nfunction f() { return true }")
	h.Set([]Source{s})
	if !h.Shut("a") {
		t.Error("open, though the person was told of nothing")
	}
	s.Told = []Mark{{KnowsSites, "a"}, {KnowsContents, "a"}}
	h.Set([]Source{s})
	if h.Shut("a") {
		t.Error("shut, though the person allowed it")
	}
}
