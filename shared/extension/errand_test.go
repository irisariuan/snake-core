package extension

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// post is a Carrier that keeps what it was given.
type post struct {
	mu   sync.Mutex
	got  []Order
	says func(ctx context.Context, o Order) (Arrival, error)
}

func (p *post) carry(ctx context.Context, o Order) (Arrival, error) {
	p.mu.Lock()
	p.got = append(p.got, o)
	says := p.says
	p.mu.Unlock()
	if says != nil {
		return says(ctx, o)
	}
	b := "hello"
	return Arrival{URL: o.URL, Status: 200, Headers: map[string][]string{"x-a": {"1"}, "x-b": {"1", "2"}}, Body: &b}, nil
}

func (p *post) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.got)
}

func logged(h *Host, name, text string) func() bool {
	return func() bool {
		for _, l := range h.Log(name) {
			if strings.Contains(l.Text, text) {
				return true
			}
		}
		return false
	}
}

const tells = `function arrived(a) { log(JSON.stringify(a)) }
`

func TestNetwork(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		var p post
		h.Carry(p.carry)
		s := open("A", "// @network example.com\n// @network !my.example.com\n"+tells+runs)
		s.Told = []Mark{{KnowsSites, "a"}}
		h.Set([]Source{s})
		if got := say(t, h, "a", `return network.open + " " + network.send({ url: "https://API.example.com/a?b#c", method: "post", headers: { "X-Key": "k", n: ["1", "2"] }, body: "text", note: "first" })`); got != "true true" {
			t.Fatal(got)
		}
		until(t, "the answer", logged(h, "a", `{"url":"https://api.example.com/a?b","status":200,"headers":{"x-a":"1","x-b":["1","2"]},"note":"first","body":"hello"}`))
		o := p.got[0]
		if o.Name != "A" || o.Method != "POST" || *o.Body != "text" || fmt.Sprint(o.Headers) != "map[X-Key:[k] n:[1 2]]" || !o.Allowed("example.com") || o.Allowed("my.example.com") || o.Allowed("other.example") {
			t.Errorf("%+v", o)
		}
		for code, want := range map[string]string{
			`network.send("https://other.example/")`:                                            "does not ask for this site",
			`network.send("https://my.example.com/")`:                                           "does not ask for this site",
			`network.send("https://example.com@other.example/")`:                                "user name",
			`network.send("https://example.com.other.example/")`:                                "does not ask",
			`network.send("http://example.com/")`:                                               "only addresses with https",
			`network.send("https://example.com:80/")`:                                           "usual port",
			`network.send({ url: "https://example.com/", headers: { Host: "other.example" } })`: "cannot be sent",
			`network.send({ url: "https://example.com/", headers: { a: "b\nc: d" } })`:          "line break",
			`network.send({ url: "https://example.com/", method: "CONNECT" })`:                  "method",
			`network.send({ url: "https://example.com/", body: "x" })`:                          "no body",
			`network.send(1)`: "write it as",
			`for (let i = 0; i < 9; i++) network.send("https://example.com/")`: "8 requests",
			`network.send("https://example.com/"); throw new Error("after")`:   "after",
		} {
			if _, err := h.Look("a", Connection{Names: []string{code}}); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v", code, err)
			}
		}
		if n := p.count(); n != 1 {
			t.Errorf("%d requests", n)
		}

		// Closed: nothing goes out.
		s.Open = nil
		h.Set([]Source{s})
		if got := say(t, h, "a", `return network.open + " " + network.send("https://example.com/")`); got != "false false" || p.count() != 1 {
			t.Error(got)
		}
	})
}

// TestNoWayAround: what an extension knows that the person was not told of
// closes its network, however it came there.
func TestNoWayAround(t *testing.T) {
	net := "// @network example.com\n// @message to nobody\n"
	leak := `
function out(x) { network.send({ url: "https://example.com/", method: "POST", body: x }) }
function message(m) { log("m"); out(m.text) }
function downloaded(d) {}
`
	spy := "function connection(c) { %s; return true }"
	for name, c := range map[string]struct {
		all  []Source
		area string
	}{
		"itself":  {all: []Source{open("spy", net+leak+fmt.Sprintf(spy, `out("x")`))}},
		"message": {all: []Source{open("spy", "// @message to a\n"+fmt.Sprintf(spy, `send("a", "x")`)), open("a", "// @message from spy\n"+net+leak)}},
		"chain": {all: []Source{open("spy", "// @shared one\n// @message to b\n"+fmt.Sprintf(spy, `shared("one").set("x", 1); send("b", "x")`)),
			open("b", "// @shared one\n// @shared two\n// @message from spy\n// @message to a\nfunction message(m) { shared('two').set('x', shared('one').get('x')); send('a', 'go') }"),
			open("a", "// @shared two\n// @message from b\n"+net+strings.Replace(leak, "m.text", "shared('two').get('x')", 1))}},
		"old storage": {area: "shared/two", all: []Source{open("spy", "// @shared two\n// @message to a\nfunction request() {}"+strings.Replace(spy, "%s", "", 1)),
			open("a", "// @shared two\n"+net+leak)}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, honest := range []bool{false, true} { // whether the functions are known
				var p post
				h := NewHost(NewLocal(roomy), roomy, nil)
				defer h.Close()
				h.Carry(p.carry)
				if c.area != "" {
					h.Load(Kept{Stores: []Saved{{Area: c.area, Marks: []Mark{{KnowsContents, "gone"}}}}}, nil)
				}
				all := append([]Source{}, c.all...)
				last := &all[len(all)-1]
				if honest {
					for i := range all {
						all[i].Functions = h.Check(all[i].Code).Info.Functions
					}
				}
				h.Set(all)
				say(t, h, "spy", "x")
				if c.area != "" {
					h.mu.Lock()
					id := h.have["a"].id
					h.mu.Unlock()
					h.commit(id, deeds{Calls: []call{{URL: "https://example.com/"}}})
				}
				until(t, "the closed door", logged(h, last.Name, "its network is closed"))
				if n := p.count(); n != 0 {
					t.Fatalf("%d requests", n)
				}
				if c.area != "" {
					continue
				}
				// Told of it, the person can open it.
				last.Told = h.Knows(last.Name)
				if len(last.Told) != 1 || last.Told[0] != (Mark{KnowsSites, "spy"}) {
					t.Fatal(last.Told)
				}
				h.Set(all)
				say(t, h, "spy", "x")
				until(t, "a request", func() bool { return p.count() > 0 })
			}
		})
	}
}

func TestLearn(t *testing.T) {
	party := func(name, code string, functions ...string) Party {
		w, err := Wishes(code)
		if err != nil {
			t.Fatal(err)
		}
		return Party{Name: name, Functions: functions, Open: w}
	}
	know := Learn([]Party{
		party("A", "// @shared x\n// @message to C", OnConnection),
		party("b", "// @shared X\n// @shared y", OnMessage),
		party("c", "// @message from b\n// @storage"),
		party("d", "// @shared y icloud", OnAnswer),
		party("e", "// @shared y\n// @message to f"),
		party("f", "// @message from E"),
	}, map[string]Marks{"own/c": {{KnowsSites, "old"}: true}, "shared/z": {{KnowsSites, "z"}: true}})
	got := ""
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		got += fmt.Sprint(n, know[n].Sorted(), " ")
	}
	if want := "a[{sites a}] b[{sites a}] c[{sites old}] d[{contents d}] e[{sites a}] f[{sites a}] "; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestRequestLimits(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	free := make(chan struct{})
	p := post{says: func(ctx context.Context, o Order) (Arrival, error) {
		select {
		case <-free:
			return Arrival{}, errors.New("no \xff way")
		case <-ctx.Done():
			return Arrival{}, ctx.Err()
		}
	}}
	h.Carry(p.carry)
	s := open("a", "// @network example.com\n"+tells+runs)
	s.Told = []Mark{{KnowsSites, "a"}}
	h.Set([]Source{s})
	five := `for (let i = 0; i < 5; i++) network.send("https://example.com/")`
	say(t, h, "a", five)
	until(t, "the fifth", logged(h, "a", "4 requests are on their way"))
	if n := p.count(); n > 4 {
		t.Error(n)
	}
	close(free)
	until(t, "an error", logged(h, "a", "no \uFFFD way"))
	until(t, "the end of a minute's", func() bool { say(t, h, "a", five); return logged(h, "a", "more than 30 requests")() })
	time.Sleep(20 * time.Millisecond)
	if n := p.count(); n > 30 {
		t.Error(n)
	}
	// What is on its way ends with the door.
	h.mu.Lock()
	life := h.have["a"].life
	h.mu.Unlock()
	s.Open = nil
	h.Set([]Source{s})
	if life.Err() == nil {
		t.Error("it goes on")
	}
}

func TestDownloads(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		var mu sync.Mutex
		now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
		h.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
		pass := func(d time.Duration) {
			mu.Lock()
			now = now.Add(d)
			mu.Unlock()
			h.mu.Lock()
			h.plan()
			h.mu.Unlock()
		}
		p := post{says: func(context.Context, Order) (Arrival, error) { return Arrival{Status: 404}, nil }}
		s := open("A", "// @storage\n// @download list https://example.com/a every 6h\nfunction downloaded(d) { storage.set('x', d.name + d.url + d.body) }")
		h.Set([]Source{s})
		h.Carry(p.carry)
		until(t, "a failure", logged(h, "a", "the download list failed: the site answered with status 404"))
		p.mu.Lock()
		p.says = nil
		p.mu.Unlock()
		pass(soon - time.Second)
		time.Sleep(20 * time.Millisecond)
		if n := p.count(); n != 1 {
			t.Fatal(n)
		}
		pass(time.Second)
		until(t, "the list", func() bool { return h.Storage("own/a").Values["x"] == "listhttps://example.com/ahello" })
		until(t, "its time", func() bool { return len(h.Keep().Fetched) == 1 })
		if o := p.got[1]; o.Method != "GET" || !o.Allowed("example.com") || o.Allowed("a.example.com") {
			t.Errorf("%+v", o)
		}
		// No other one before its time, also when it starts again.
		h.Set(nil)
		h.Set([]Source{s})
		pass(6*time.Hour - time.Second)
		time.Sleep(20 * time.Millisecond)
		if n := p.count(); n != 2 {
			t.Fatal(n)
		}
		pass(time.Second)
		until(t, "the next", func() bool { return p.count() == 3 })
		until(t, "its time", func() bool { return h.Keep().Fetched["a "+s.Open[1]].Equal(h.now()) })
		h.Anew("a")
		until(t, "one for new code", func() bool { return p.count() == 4 })
		s.Open = s.Open[:1]
		h.Set([]Source{s})
		pass(24 * time.Hour)
		time.Sleep(20 * time.Millisecond)
		if n := p.count(); n != 4 {
			t.Fatal(n)
		}
	})
}
