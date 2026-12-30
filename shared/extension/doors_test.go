package extension

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// onBoth runs a test here and with a process of its own.
func onBoth(t *testing.T, test func(t *testing.T, h *Host)) {
	t.Run("local", func(t *testing.T) {
		h := NewHost(NewLocal(patient), patient, nil)
		defer h.Close()
		test(t, h)
	})
	t.Run("process", func(t *testing.T) {
		var n atomic.Int32
		h := NewHost(NewProcess(patient, worker(t, "serve", &n)), patient, nil)
		defer h.Close()
		test(t, h)
	})
}

// say asks function connection with a word in place of a name, and gives its
// word.
func say(t *testing.T, h *Host, name, word string) string {
	t.Helper()
	v, err := h.Connection(name, Connection{Names: []string{word}})
	if err != nil {
		t.Fatalf("%s %s: %v", name, word, err)
	}
	return v.Word
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("not in time: ", what)
}

func open(name, code string) Source {
	s := Source{Name: name, Code: code, Allowed: true}
	wishes, _ := Wishes(code)
	for _, w := range wishes {
		s.Open = append(s.Open, w.Door)
	}
	return s
}

// desk runs any code: the name of the connection is "return " + it.
const runs = `
function connection(c) { return String((0, eval)("(() => {" + c.names[0] + "})()")); }
function request(r) { r.headers.x = String((0, eval)("(() => {" + r.url.slice(18) + "})()")); }
`

func TestStorage(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		var saves atomic.Int32
		h.Load(Kept{}, func() { saves.Add(1) })
		s := open("A", "// @storage\n"+runs)
		s.Told = []Mark{{KnowsSites, "a"}, {KnowsContents, "a"}}
		h.Set([]Source{s})
		for _, c := range [][2]string{
			{`return storage.open + " " + storage.get("a") + " " + storage.set("a", 1) + " " + storage.get("a")`, "true undefined true 1"},
			{`return typeof storage.get("a") + storage.names()`, "stringa"},
			{`storage.set("b", "é\ud800"); storage.set("a", null); return storage.names() + storage.get("a")`, "bundefined"},
			{`return storage.get("b") === "é\ufffd"`, "true"},
			{`storage.set("a", "2"); storage.set("b"); return storage.names()`, "a"},
			// Not one of these is there.
			{`return typeof shared + typeof send + typeof snake_call + typeof call`, "undefinedundefinedundefinedundefined"},
		} {
			if got := say(t, h, "a", c[0]); got != c[1] {
				t.Errorf("%s: %q", c[0], got)
			}
		}
		// The other script of the same extension sees it.
		c, err := h.Request("a", Message{URL: `https://a.example/return storage.get("a")`, Method: "GET"})
		if err != nil || c.Message.Headers["x"][0] != "2" {
			t.Errorf("%+v %v", c, err)
		}
		// A call that fails has changed nothing.
		if _, err := h.Connection("a", Connection{Names: []string{`storage.set("a", "3"); throw new Error("no")`}}); KindOf(err) != Code {
			t.Error(err)
		}
		if got := say(t, h, "a", `return storage.get("a")`); got != "2" {
			t.Error(got)
		}
		until(t, "a save", func() bool { return saves.Load() == 3 })

		// Both walls of the room.
		for code, want := range map[string]string{
			`storage.set("big", "x".repeat(262144))`:                                        "room for 256 KB",
			`storage.set("", 1)`:                                                            "1 to 256",
			`storage.set("x".repeat(257), 1)`:                                               "1 to 256",
			`for (let i = 0; i < 1001; i++) storage.set("n" + i, "")`:                       "1000 values",
			`for (let i = 0; i < 3; i++) storage.set("b", "x".repeat(250000)); return "ok"`: "",
		} {
			_, err := h.Look("a", Connection{Names: []string{code}})
			if want == "" != (err == nil) || err != nil && !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v", code, err)
			}
		}

		// Nothing comes of a look.
		h.Look("a", Connection{Names: []string{`storage.set("look", "1")`}})
		if s := h.Storage("own/a"); len(s.Values) != 1 {
			t.Error(s.Values)
		}

		// What the person puts there counts from now on, and closing the door too.
		h.Put(Saved{Area: "own/a", Values: map[string]string{"a": "mine"}})
		until(t, "the new value", func() bool { return say(t, h, "a", `return storage.names() + storage.get("a")`) == "amine" })
		s.Open = nil
		h.Set([]Source{s})
		if got := say(t, h, "a", `return storage.open + " " + storage.get("a") + storage.set("a", 1) + storage.names().length`); got != "false undefinedfalse0" {
			t.Error(got)
		}
		if s := h.Storage("own/a"); s.Values["a"] != "mine" {
			t.Error(s)
		}
	})
}

func TestStorageAtStart(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	h.Load(Kept{Stores: []Saved{{Area: "own/a", Values: map[string]string{"n": "7"}}}}, nil)
	h.Set([]Source{open("a", "// @storage\nconst n = storage.get('n'); function connection() { return n }")})
	if got := say(t, h, "a", ""); got != "7" {
		t.Error(got)
	}
	h.Set([]Source{open("a", "// @storage\nstorage.set('n', 8); function connection() {}")})
	if _, err := h.Connection("a", Connection{}); err == nil || !strings.Contains(err.Error(), "inside a function") {
		t.Error(err)
	}
}

func TestShared(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		// Neither a, which writes, nor c, which only c reads from b.
		a, b := open("a", "// @shared Ads\n"+runs), open("b", "// @storage\n// @shared ads\n// @shared more\n"+runs)
		c, d := open("c", "// @shared more\n"+strings.Replace(runs, "connection", "none", 1)), open("d", "// @shared ads\n// @storage")
		d.Open = nil
		h.Set([]Source{a, b, c, d})
		if m := h.Knows("c"); len(m) != 0 {
			t.Error(m)
		}
		say(t, h, "a", `shared("ads").set("x", "from a")`)
		until(t, "the value of a", func() bool { return say(t, h, "b", `return shared("ADS").get("x")`) == "from a" })
		if got := say(t, h, "b", `try { shared("other"); return "there" } catch (e) { return e.name + storage.names() }`); got != "TypeError" {
			t.Error(got)
		}
		if got := say(t, h, "b", `try { shared(""); return "there" } catch (e) { return e.name }`); got != "TypeError" {
			t.Error(got)
		}
		// b knows both, and hands that on with whatever it writes.
		if m := h.Knows("b"); fmt.Sprint(m) != "[{sites a} {sites b}]" {
			t.Error(m)
		}
		say(t, h, "b", `shared("more").set("x", 1)`)
		if m := h.Knows("c"); fmt.Sprint(m) != "[{sites a} {sites b}]" {
			t.Error(m)
		}
		if m := h.Knows("d"); len(m) != 0 {
			t.Error("a closed door told something", m)
		}
		// The mark stays when the value and the writers are gone, until the
		// storage is emptied.
		say(t, h, "b", `shared("more").set("x")`)
		h.Set([]Source{c})
		kept := h.Keep().Stores
		if len(kept) != 2 || kept[1].Area != "shared/more" || len(kept[1].Values) != 0 || len(kept[1].Marks) != 2 {
			t.Error(kept)
		}
		c.Code += " "
		h.Set([]Source{c})
		if m := h.Knows("c"); len(m) != 2 {
			t.Error(m)
		}
		h.Put(Saved{Area: "shared/more"})
		c.Code += " "
		h.Set([]Source{c})
		if m := h.Knows("c"); len(m) != 0 {
			t.Error(m)
		}
	})
}

func TestMessages(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		reader := open("Reader", "// @message to sorter\n// @message to closed\n// @message to deaf\n"+runs)
		sorter := open("sorter", `// @message from READER
// @message to reader
let last = ""; function message(m) { log(m.from + ":" + m.text); if (m.text === "bad") throw new Error("no"); send("reader", "back") }`)
		closed := open("closed", "// @message from reader\nfunction message(m) { log('got ' + m.text) }")
		closed.Open = nil
		deaf := open("deaf", "function message(m) { log('got ' + m.text) }")
		h.Set([]Source{reader, sorter, closed, deaf})
		if got := say(t, h, "reader", `return send("Sorter", "one") + " " + send("closed", 1) + " " + send("deaf", 1) + " " + send("nobody", 1)`); got != "true true true false" {
			t.Error(got)
		}
		says := func(name, text string) bool {
			for _, l := range h.Log(name) {
				if strings.Contains(l.Text, text) {
					return true
				}
			}
			return false
		}
		until(t, "the message", func() bool { return says("sorter", "Reader:one") })
		until(t, "why it is lost", func() bool { return says("reader", "closed takes no messages") })
		if says("closed", "got") || says("deaf", "got") {
			t.Error("a message came through a closed door")
		}
		if m := h.Knows("sorter"); fmt.Sprint(m) != "[{sites reader}]" {
			t.Error(m)
		}
		if m := h.Knows("closed"); len(m) != 0 {
			t.Error(m)
		}
		// Three that fail stop messages, not the rest.
		say(t, h, "reader", `send("sorter", "bad"); send("sorter", "bad"); send("sorter", "bad"); send("sorter", "two")`)
		until(t, "the pause", func() bool { return !h.State("sorter").Paused.IsZero() })
		if h.Ready("sorter", OnConnection) != nil || h.Ready("sorter", OnMessage) == nil {
			t.Error("the wrong ones are paused")
		}
		if _, err := h.Connection("reader", Connection{Names: []string{`send("sorter", "x".repeat(65537))`}}); err == nil {
			t.Error("a message that is too long")
		}
		if _, err := h.Connection("reader", Connection{Names: []string{`for (let i = 0; i < 17; i++) send("sorter", "")`}}); err == nil {
			t.Error("too many in a call")
		}
	})
}

// TestEcho: two that answer each other for ever come to an end.
func TestEcho(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		echo := func(name, other string) Source {
			return open(name, "// @storage\n// @message to "+other+"\n// @message from "+other+`
function message(m) { storage.set("n", +(storage.get("n") ?? 0) + 1); send("`+other+`", m.text); }
function connection() { send("`+other+`", "go") }`)
		}
		h.Set([]Source{echo("a", "b"), echo("b", "a")})
		say(t, h, "a", "")
		until(t, "the end", func() bool {
			for _, l := range append(h.Log("a"), h.Log("b")...) {
				if strings.Contains(l.Text, "more than 60") {
					return true
				}
			}
			return false
		})
		time.Sleep(50 * time.Millisecond)
		if n := h.Storage("own/b").Values["n"]; n != "60" {
			t.Error(n)
		}
	})
}

// TestProcessDies: the next one has the values too.
func TestProcessDies(t *testing.T) {
	var n atomic.Int32
	p := NewProcess(roomy, worker(t, "serve", &n))
	h := NewHost(p, roomy, nil)
	defer h.Close()
	h.Set([]Source{open("a", "// @storage\n"+runs), open("b", "// @storage\n"+runs)})
	say(t, h, "a", `storage.set("x", "1")`)
	p.mu.Lock()
	l := p.live
	p.mu.Unlock()
	l.end()
	if got := say(t, h, "a", `return storage.get("x")`); got != "1" || n.Load() != 2 {
		t.Error(got, n.Load())
	}
}

// TestTakenOverDoors: a process that says anything gets nothing more than the
// doors of the extension it names.
func TestTakenOverDoors(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	b := open("b", "// @storage")
	b.Open = nil
	h.Set([]Source{open("a", "// @storage\n// @message to b"), b, open("c", "// @storage\n// @message from a\nfunction message(m) { log('got') }")})
	v, bad := "x", "\xff"
	big := strings.Repeat("x", roomy.Store+1)
	for id := uint64(0); id < 5; id++ {
		for _, area := range []string{"", "own/b", "own/c", "shared/x", "icloud/own/a"} {
			if id != 3 || area != "own/c" {
				h.commit(id, deeds{Writes: []Write{{Area: area, Name: "n", Value: &v}}, Sends: []send{{"c", "x"}, {"", "x"}}, Calls: []call{{URL: "https://a.example/"}}})
			}
		}
	}
	h.commit(1, deeds{Writes: []Write{{Area: "own/a", Name: "", Value: &v}, {Area: "own/a", Name: "n", Value: &bad}, {Area: "own/a", Name: bad, Value: &v, gen: 0}, {Area: "own/a", Name: "n", Value: &big}, {Area: "own/a", Name: "n", Value: &v, gen: 9}, {Area: "own/a", Name: strings.Repeat("n", 257), Value: &v, gen: 0}}})
	time.Sleep(50 * time.Millisecond)
	for _, s := range h.Keep().Stores {
		if len(s.Values) > 0 {
			t.Errorf("%s: %d values", s.Area, len(s.Values))
		}
	}
	if len(h.Log("c")) > 0 {
		t.Error(h.Log("c"))
	}

	for _, p := range []packedDeeds{
		{Writes: []packedWrite{{"own/a", 0, 5, -1, false}}}, {Writes: []packedWrite{{"own/a", 0, 1, -2, false}}}, {Writes: []packedWrite{{"own/a", 0, -1, 1, false}}},
		{Sends: []packedSend{{"c", 1 << 40}}}, {Sends: make([]packedSend, sendsMost+1)},
	} {
		body := "abc"
		if d, err := p.unpack(&body); err == nil {
			t.Errorf("%+v: %+v", p, d)
		}
	}
}

// TestTrialDoors: code that is tried has doors, and nothing comes of it.
func TestTrialDoors(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	h.Load(Kept{Stores: []Saved{{Area: "own/", Values: map[string]string{"x": "1"}}}}, nil)
	code := "// @storage\n// @shared s\n// @message to b\n" + runs
	if r := h.Check(code); r.Err != nil || len(r.Info.Wishes) != 3 {
		t.Errorf("%+v", r)
	}
	r := h.TryConnection(code, Connection{Names: []string{`const a = storage.get("x"); storage.set("x", 2); shared("s").set("x", 3); send("b", 1); return a + storage.get("x")`}})
	if r.Err != nil || r.Connection.Word != "undefined2" {
		t.Errorf("%+v", r)
	}
	if s := h.Keep().Stores; len(s) != 1 || s[0].Values["x"] != "1" {
		t.Error(s)
	}
	if r := h.Check("//\n// @shared"); r.Err == nil || r.Err.Line != 2 {
		t.Errorf("%+v", r.Err)
	}
}
