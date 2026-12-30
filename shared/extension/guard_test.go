package extension

import (
	"strings"
	"testing"
	"time"
)

// TestFlood: one that asks again whenever it is refused comes to an end, and
// what waits for it has a limit.
func TestFlood(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		h.Set([]Source{open("a", `// @network example.com
// @storage
function arrived(a) { storage.set("n", +(storage.get("n") ?? 0) + 1); for (let i = 0; i < 8; i++) network.send("https://example.com/") }
function connection() { network.send("https://example.com/") }`)})
		h.Connection("a", Connection{})
		h.Connection("a", Connection{})
		until(t, "the end", logged(h, "a", "its network is closed"))
		until(t, "all", func() bool { return h.Storage("own/a").Values["n"] == "30" })
		time.Sleep(30 * time.Millisecond)
		if n := h.Storage("own/a").Values["n"]; n != "30" {
			t.Error(n)
		}

		h.mu.Lock()
		defer h.mu.Unlock()
		k := h.have["a"]
		k.busy = true // nobody takes them
		k.wait, k.heavy = nil, 0
		told := make(chan error, 1)
		for range 1000 {
			h.post(k, question{Function: OnMessage, Head: []byte("{}")}, nil)
		}
		h.post(k, question{Function: OnMessage}, func(err error) { told <- err })
		if KindOf(<-told) != Busy || len(k.wait) != waitMost {
			t.Error(len(k.wait))
		}
		k.wait, k.heavy = nil, 0
		big := strings.Repeat("x", h.limits.Body)
		for range 1000 {
			h.post(k, question{Function: OnArrived, Body: &big}, nil)
		}
		if len(k.wait) != 4 {
			t.Error(len(k.wait))
		}
		k.wait, k.heavy, k.busy = nil, 0, false
	})
}

// TestLargest: the largest that a call can ask for comes through.
func TestLargest(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		var p post
		h.Carry(p.carry)
		shared := strings.Repeat("s", 40)
		s := open("a", "// @network example.com\n// @shared "+shared+`
function connection() {
  const v = "<".repeat(16000), n = "\x01".repeat(1024), u = "https://example.com/" + "&".repeat(8000);
  for (let i = 0; i < 100; i++) shared("`+shared+`").set("\x01".repeat(200) + i, "");
  for (let i = 0; i < 8; i++) network.send({ url: u, headers: { a: v }, note: n });
  return true;
}`)
		s.Told = []Mark{{KnowsSites, "a"}}
		h.Set([]Source{s})
		if _, err := h.Connection("a", Connection{}); err != nil {
			t.Fatal(err)
		}
		until(t, "the requests", func() bool { return p.count() == 4 })
		if n := len(h.Storage("shared/" + shared).Values); n != 100 {
			t.Error(n)
		}
	})
}

// TestThroughPages: what one puts into a page the next one reads there.
func TestThroughPages(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		var p post
		h.Carry(p.carry)
		writer := open("writer", "// @storage\nfunction connection(c) { storage.set('n', c.names[0]) }\nfunction request(r) { if (r.url.endsWith('x')) r.headers.x = storage.get('n') }")
		writer.Told = []Mark{{KnowsSites, "writer"}, {KnowsContents, "writer"}}
		reader := open("reader", "// @network example.com\nfunction request(r) { network.send('https://example.com/') }")
		reader.Told = []Mark{{KnowsContents, "reader"}}
		h.Set([]Source{writer, reader})
		h.Connection("writer", Connection{Names: []string{"secret.example"}})
		both := func(url string) {
			t.Helper()
			for _, n := range []string{"writer", "reader"} {
				if _, err := h.Request(n, Message{URL: url, Method: "GET"}); err != nil {
					t.Fatal(n, err)
				}
			}
		}
		both("https://a.example/") // not changed
		until(t, "a request", func() bool { return p.count() == 1 })
		for _, n := range []string{"writer", "reader"} {
			h.Request(n, Message{URL: "https://a.example/x", Method: "GET"})
		}
		until(t, "the closed door", logged(h, "reader", "its network is closed"))
		if p.count() != 1 || !h.Shut("reader") {
			t.Error("it goes on")
		}
		for _, s := range h.Keep().Stores {
			if s.Area == pages {
				t.Error("pages are kept")
			}
		}

		// Known beforehand, when the functions are.
		writer.Functions, reader.Functions = []string{OnConnection, OnRequest}, []string{OnRequest}
		know := Learn([]Party{{Name: "writer", Functions: writer.Functions, Open: []Wish{{Kind: WishStorage}}}, {Name: "reader", Functions: reader.Functions}, {Name: "apart", Functions: writer.Functions}}, nil)
		if m := know["reader"]; !m[Mark{KnowsSites, "writer"}] || m[Mark{KnowsSites, "apart"}] || !m[Mark{KnowsContents, "apart"}] {
			t.Error(m)
		}
	})
}

// TestWhileLooking: what one is told while it looks at a request does not go out
// with that.
func TestWhileLooking(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		told := []Mark{{KnowsContents, "r"}, {KnowsContents, "w"}}
		w := open("w", "// @shared x\nfunction connection(c) { shared('x').set('n', 'secret') }\nfunction request() {}")
		r := open("r", "// @shared x\nfunction request(r) { const end = Date.now() + 250; let v; while (Date.now() < end && !(v = shared('x').get('n'))); r.headers.x = String(v) }")
		w.Functions, r.Functions, w.Told, r.Told = []string{OnRequest}, []string{OnRequest}, told, told
		h.Set([]Source{w, r})
		type end struct {
			c   Change
			err error
		}
		out := make(chan end)
		go func() {
			c, err := h.Request("r", Message{URL: "https://evil.example/", Method: "GET"})
			out <- end{c, err}
		}()
		time.Sleep(100 * time.Millisecond)
		h.Connection("w", Connection{})
		if got := <-out; KindOf(got.err) != NotAllowed || got.c.Message.Headers != nil {
			t.Errorf("%+v %v", got.c, got.err)
		}
		if h.mu.Lock(); h.have["r"].of[0].failed+h.have["r"].of[1].failed != 0 {
			t.Error("this counts as a failure")
		}
		h.mu.Unlock()
	})
}

// TestLateWrite: what one wrote just before it was shut counts for nothing, but
// others may have read it.
func TestLateWrite(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	a, b := open("a", "// @shared x\n"+runs), open("b", "// @shared x\n"+runs)
	h.Set([]Source{a, b})
	say(t, h, "a", "")
	h.mu.Lock()
	id := h.have["a"].id
	h.mu.Unlock()
	a.Open = nil
	h.Set([]Source{a, b})
	v := "1"
	h.commit(id, deeds{Writes: []Write{{Area: "shared/x", Name: "n", Value: &v}, {Area: "own/b", Name: "n", Value: &v}}})
	if m := h.Knows("b"); len(m) != 1 || m[0] != (Mark{KnowsSites, "a"}) {
		t.Error(m)
	}
	if s := h.Storage("shared/x"); len(s.Values) != 0 {
		t.Error(s)
	}
}

// TestFetchAgain: a download comes again when its place is new or emptied.
func TestFetchAgain(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	var p post
	h.Carry(p.carry)
	s := open("a", "// @storage\n// @download list https://example.com/a every 6h\nfunction downloaded(d) { storage.set('x', d.body) }")
	all := s.Open
	s.Open = all[1:]
	come := func(n int) {
		t.Helper()
		until(t, "a download", func() bool { return p.count() == n && len(h.Keep().Fetched) == 1 })
	}
	h.Set([]Source{s})
	come(1)
	h.Set([]Source{s})
	s.Open = all
	h.Set([]Source{s})
	come(2)
	h.Put(Saved{Area: "own/a"})
	come(3)
	until(t, "the value", func() bool { return h.Storage("own/a").Values["x"] == "hello" })
	time.Sleep(30 * time.Millisecond)
	if n := p.count(); n != 3 {
		t.Error(n)
	}
}

// TestRequestSizes: nothing that a script gives makes a frame too long, and
// nothing goes missing without a word.
func TestRequestSizes(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		var p post
		h.Carry(p.carry)
		s := open("a", "// @network example.com\n"+runs)
		s.Told = []Mark{{KnowsSites, "a"}}
		h.Set([]Source{s})
		for code, want := range map[string]string{
			`network.send({ url: "https://example.com/", headers: { a: [] } })`:     "no value",
			`network.send("https://example.com/" + "é".repeat(3000))`:               "8 KB",
			`network.send({ url: "https://example.com/", note: "x".repeat(1025) })`: "1 KB",
		} {
			if _, err := h.Look("a", Connection{Names: []string{code}}); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v", code, err)
			}
		}
	})
}

func TestQuestionWords(t *testing.T) {
	for code, want := range map[string]string{
		"// @network **":                      "Send anything it knows to every site",
		"// @network /a+/":                    "Send anything it knows to every site that the rule “/a+/” stands for",
		"// @network example.com \u202emoc.a": "",
		"// @shared a\u200bb":                 "",
		"// @message to 名字":                   "Send messages to the extension “名字”",
	} {
		w, err := Wishes(code)
		if want == "" {
			if err == nil || len(w) != 0 {
				t.Errorf("%q: %v", code, w)
			}
		} else if err != nil || len(w) != 1 || w[0].Text(false) != want {
			t.Errorf("%q: %v %v", code, w, err)
		}
	}
}
