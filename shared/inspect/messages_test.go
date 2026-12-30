package inspect

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/websock"
)

type fakeSite struct {
	io.Reader
	bytes.Buffer
}

func (f *fakeSite) Read(b []byte) (int, error) { return f.Reader.Read(b) }
func (f *fakeSite) Close() error               { return nil }

// open is an exchange that became a WebSocket on which the site says these
// things.
func open(h *Hub, rules []*content.Rule, says ...string) (*Exchange, io.ReadWriteCloser) {
	var in []byte
	for _, s := range says {
		in = append(append(in, 0x81, 126, byte(len(s)>>8), byte(len(s))), s...)
	}
	x := Begin(Options{Hub: h, Host: "a.test", Proto: "http/1.1", Rules: rules})
	req, _ := http.NewRequest("GET", "https://a.test/ws", nil)
	req.Header = http.Header{"Upgrade": {"websocket"}, "Sec-Websocket-Extensions": {"permessage-deflate"}}
	x.Request(req, "a.test")
	if req.Header["Sec-Websocket-Extensions"] != nil {
		panic("the site is offered an extension")
	}
	r := &http.Response{StatusCode: 101, Header: http.Header{"Upgrade": {"websocket"}}, Body: &fakeSite{Reader: bytes.NewReader(in)}}
	x.Response(r, "a.test")
	return x, r.Body.(io.ReadWriteCloser)
}

func TestMessagesKept(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	x, c := open(h, nil, "one", "two")
	v := h.Subscribe()
	defer v.Close()
	if evs := v.Events(); len(evs) != 1 || !evs[0].WebSocket || len(evs[0].Messages) != 0 {
		t.Fatalf("%+v", evs)
	}
	buf := make([]byte, 7) // one message
	io.ReadFull(c, buf)
	if evs := v.Events(); len(evs) != 1 || len(evs[0].Messages) != 1 || evs[0].Messages[0].Text != "one" {
		t.Fatalf("%+v", evs)
	}
	io.ReadFull(c, buf)
	// A viewer gets each once; what another machine sends is added here.
	evs := v.Events()
	if len(evs) != 1 || len(evs[0].Messages) != 1 || evs[0].Messages[0].Text != "two" {
		t.Fatalf("%+v", evs)
	}
	far := &Hub{KeepAll: true}
	far.SetContent(true)
	for _, text := range []string{"one", "two", "two"} {
		e := evs[0]
		e.Messages = []Message{{N: uint64(len(text) + strings.Index("onetwo", text)), Text: text}}
		far.Remote(e)
	}
	if e, _ := far.Event(evs[0].ID | remoteIDs); len(e.Messages) != 2 || far.size != e.size() {
		t.Errorf("%+v, %d", e, far.size)
	}
	if b, _ := json.Marshal(h.After(0)); strings.Contains(string(b), "two") || !strings.Contains(string(b), `"msgs_received":2`) {
		t.Errorf("a list has the messages: %s", b)
	}
	// It stays while requests come and go, and goes once it is over.
	for range 2 * hubKeep {
		h.publish(Event{ID: h.next(), Done: true}, false, h.gen, h.gen)
	}
	if e, ok := h.Event(x.ev.ID); !ok || len(e.Messages) != 2 || len(h.ring) != hubKeep {
		t.Fatalf("%v %+v", ok, e)
	}
	c.Close()
	for range 2 {
		h.publish(Event{ID: h.next(), Done: true}, false, h.gen, h.gen)
	}
	if _, ok := h.Event(x.ev.ID); ok || h.size != 0 {
		t.Error("still there", h.size)
	}
}

func TestMessagesBounded(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	x, c := open(h, nil, append(make([]string, messagesKeep), "last")...)
	io.Copy(io.Discard, c)
	e, _ := h.Event(x.ev.ID)
	if n := len(e.Messages); n != messagesKeep*7/8 || cap(e.Messages) > messagesKeep || e.Messages[n-1].Text != "last" {
		t.Errorf("%d kept", n)
	}
	var big []string
	for range 40 {
		big = append(big, strings.Repeat("é", 32<<10-1))
	}
	x, c = open(h, nil, big...)
	io.Copy(io.Discard, c)
	if e, _ = h.Event(x.ev.ID); len(e.Messages) < 13 || len(e.Messages) > 16 || cap(e.Messages) > 32 || e.texts > messagesMax || h.size > contentMax {
		t.Errorf("%d large ones kept, %d in all", len(e.Messages), h.size)
	}
	if h.SetContent(false); h.size != 0 {
		t.Errorf("%d left", h.size)
	}
}

// When all is full the newest message is there all the same, and those of
// many connections do not take the place of everything else.
func TestMessagesWhenFull(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	x, c := open(h, nil, "one", "two")
	body := strings.Repeat("x", 64<<10)
	finished := func() {
		h.publish(Event{ID: h.next(), Done: true, HasContent: true, RespBody: body}, false, h.gen, h.gen)
	}
	for range 70 {
		finished()
	}
	io.Copy(io.Discard, c)
	if e, _ := h.Event(x.ev.ID); len(e.Messages) != 2 || h.size > contentMax {
		t.Errorf("%d kept, %d in all", len(e.Messages), h.size)
	}
	var big []string
	for range 7 {
		big = append(big, body[:60<<10])
	}
	for range 20 {
		x, c = open(h, nil, big...)
		io.Copy(io.Discard, c)
	}
	for range 40 {
		finished()
	}
	e, _ := h.Event(x.ev.ID)
	bodies, size := 0, 0
	for i := range h.ring {
		bodies += len(h.ring[i].RespBody)
		size += h.ring[i].size()
	}
	if len(e.Messages) == 0 || bodies < contentMax/3 || h.size > contentMax || h.size != size {
		t.Errorf("%d messages, %d of bodies, %d in all (%d)", len(e.Messages), bodies, h.size, size)
	}
	for range hubKeep {
		open(h, nil)
	}
	finished()
	if n := len(h.ring); n != hubKeep || !h.ring[n-1].Done || !h.ring[n-hubKeep/2].WebSocket {
		t.Error("the list is not kept short")
	}
}

// A message that is only looked at does not take more than there is room for.
func TestWatchedRoom(t *testing.T) {
	r, err := content.Rule{Index: 1, Direction: content.Upload, Where: content.InMessage, Action: "record", Pattern: "zz"}.Compile()
	if err != nil {
		t.Fatal(err)
	}
	h, held := &Hub{KeepAll: true}, 0
	start := append([]byte{0x81, 127, 0, 0, 0, 0, 0, 5, 0, 0}, make([]byte, 300<<10)...)
	for range 60 {
		_, c := open(h, []*content.Rule{r})
		defer c.Close()
		c.Write(start)
		held += cap(c.(*socket).up.buf)
	}
	if held > 12<<20 || held < 6<<20 {
		t.Errorf("%d KB held", held>>10)
	}
}

// Extensions see messages before all other rules, and only with part=message.
func TestMessagesOfExtensions(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	host := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
	defer host.Close()
	sources := []extension.Source{
		{Name: "a", Allowed: true, Code: `function websocket(m) {
			if (m.text === null) return;
			if (m.text === "bad") throw new Error("no");
			if (m.text === "stop") return "block";
			m.text = m.text.replace("one", m.sent + " " + m.url);
		}`},
		{Name: "none", Allowed: true, Code: `function request() {}`},
	}
	host.Set(sources)
	run := func(name, dir string, block bool) content.Rule {
		return content.Rule{Direction: dir, Where: content.InMessage, Action: content.Extension, Run: &content.Run{Name: name, Block: block, Only: true}}
	}
	says := func(rules []content.Rule, says ...string) (string, Event) {
		t.Helper()
		var in []byte
		for _, s := range says {
			in = append(append(in, 0x81, 126, byte(len(s)>>8), byte(len(s))), s...)
		}
		x := Begin(Options{Hub: h, Host: "a.test", Proto: "http/1.1", Rules: compile(rules), Extensions: host})
		req, _ := http.NewRequest("GET", "https://a.test/ws?b=1", nil)
		req.Header = http.Header{"Upgrade": {"websocket"}}
		x.Request(req, "a.test")
		r := &http.Response{StatusCode: 101, Header: http.Header{"Upgrade": {"websocket"}}, Body: &fakeSite{Reader: bytes.NewReader(in)}}
		x.Response(r, "a.test")
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := h.Event(x.ev.ID)
		var out []string
		for len(b) > 1 {
			n, at := int(b[1]), 2
			if n == 126 {
				n, at = int(b[2])<<8|int(b[3]), 4
			}
			out = append(out, string(b[at:at+n]))
			b = b[at+n:]
		}
		return strings.Join(out, "|"), e
	}
	got, e := says([]content.Rule{{Direction: "download", Where: "message", Action: "replace", Pattern: "wss", Replace: "WSS"}, run("a", "download", false)}, "one", "stop", "bad", "", "\xff", "two")
	if want := "false WSS://a.test/ws?b=1|bad||\xff|two"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if e.MsgsBlocked != 1 || !e.Edited || e.Blocked != "" || !e.Messages[1].Blocked || len(e.Matches) != 2 {
		t.Errorf("%+v", e)
	}
	for _, m := range e.Matches {
		if m.Action == content.Extension && (m.Count != 3 || !strings.Contains(m.Problem, "no")) {
			t.Errorf("%+v", m)
		}
	}
	if got, _ := says([]content.Rule{run("a", "download", true)}, "bad", "two"); got != "two" {
		t.Errorf("onfail=block: %q", got)
	}
	if got, e := says([]content.Rule{run("none", "download", false)}, "one"); got != "one" || len(e.Matches) != 1 || !strings.Contains(e.Matches[0].Problem, "no function websocket") {
		t.Errorf("without the function: %q %+v", got, e.Matches)
	}
	if got, _ := says([]content.Rule{run("a", "upload", true)}, "stop"); got != "stop" {
		t.Errorf("only what is sent: %q", got)
	}
	host.ClearLog("a")
	sources[0].Watch = true
	host.Set(sources)
	if got, _ := says([]content.Rule{run("a", "download", true)}, "one", "stop", "bad"); got != "one|stop|bad" {
		t.Errorf("only watching: %q", got)
	}
	if l := host.Log("a"); len(l) != 3 || !l[0].Would || l[0].Text != "would change a WebSocket message from wss://a.test/ws?b=1" || l[1].Text != "would block a WebSocket message from wss://a.test/ws?b=1" {
		t.Errorf("%+v", l)
	}
	// A side that speaks another protocol is left alone by one that changes
	// nothing.
	odd := "\xf1\x02ab rest"
	through := func(rule content.Rule) (string, error) {
		x := Begin(Options{Hub: h, Host: "a.test", Proto: "http/1.1", Rules: compile([]content.Rule{rule}), Extensions: host})
		req, _ := http.NewRequest("GET", "https://a.test/ws", nil)
		req.Header = http.Header{"Upgrade": {"websocket"}}
		x.Request(req, "a.test")
		r := &http.Response{StatusCode: 101, Header: http.Header{"Upgrade": {"websocket"}}, Body: &fakeSite{Reader: strings.NewReader(odd)}}
		x.Response(r, "a.test")
		b, err := io.ReadAll(r.Body)
		return string(b), err
	}
	for name, rule := range map[string]content.Rule{"watches": run("a", "download", true), "has no such function": run("gone", "download", false)} {
		if got, err := through(rule); got != odd || err != nil {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if _, err := through(run("gone", "download", true)); err == nil {
		t.Error("onfail=block lets through what cannot be read")
	}
	// Each that cannot be asked is noted.
	second := run("gone", "download", false)
	second.Index = 1
	if _, e := says([]content.Rule{run("none", "download", false), second}, "one", "two"); len(e.Matches) != 2 || e.Matches[0].Count != 1 {
		t.Errorf("%+v", e.Matches)
	}
	// While there is no room, nothing long is shown to it, and one that
	// watches does not hold it up.
	long := "one" + strings.Repeat(" ", socketSmall)
	_, room := host.Bodies()
	room.Take(t.Context(), extension.Phone.Bodies)
	host.ClearLog("a")
	start := time.Now()
	if got, _ := says([]content.Rule{run("a", "download", false)}, long, long, "one"); got != long+"|"+long+"|one" || time.Since(start) > socketWait/2 {
		t.Errorf("%d bytes after %v", len(got), time.Since(start))
	}
	// Nor if another line holds it.
	other := content.Rule{Direction: "download", Where: "message", Action: "replace", Pattern: "one", Replace: "two", Index: 1}
	start = time.Now()
	if got, _ := says([]content.Rule{run("a", "download", false), other}, long); !strings.HasPrefix(got, "two") || time.Since(start) > socketWait/2 {
		t.Errorf("%.9q after %v", got, time.Since(start))
	}
	if l := host.Log("a"); len(l) != 2 || !strings.Contains(l[0].Text, "not asked about some") || !strings.Contains(l[1].Text, "would change") {
		t.Errorf("%+v", l)
	}
	// Allowed to change things while a message was on its way.
	w := &side{x: Begin(Options{Hub: h, Host: "a.test", Rules: compile([]content.Rule{run("a", "download", false)}), Extensions: host}), host: "a.test", dir: "download"}
	w.Mode(websock.Text)
	sources[0].Watch = false
	host.Set(sources)
	w.Piece(websock.Text, []byte("stop"), true)
	if e := w.x.ev; len(e.Matches) != 0 || e.Edited {
		t.Errorf("%+v", e)
	}
	if got, e := says([]content.Rule{run("a", "download", false)}, long); got != long || !strings.Contains(e.Matches[0].Problem, "too many messages") {
		t.Errorf("%q %+v", got, e.Matches)
	}
	room.Give(extension.Phone.Bodies)
	// Too long for it: it is told so, and what it says of it counts.
	host.Set([]extension.Source{{Name: "a", Allowed: true, Code: `function websocket(m) { if (m.text === null) return "block" }`}})
	s := &side{x: Begin(Options{Hub: h, Host: "a.test", Rules: compile([]content.Rule{run("a", "download", false)}), Extensions: host}), host: "a.test", dir: "download"}
	if s.Mode(websock.Text) != websock.Hold {
		t.Fatal("it does not wait")
	}
	if _, drop := s.Edit(websock.Text, []byte("the start"), true); !drop {
		t.Error("the start of a long one is shown as if it were all")
	}
}

// Rules of now can have the number of one of before.
func TestCountAfterRulesChanged(t *testing.T) {
	routed := 0
	x := Begin(Options{Hub: &Hub{KeepAll: true}, Route: func() { routed++ }})
	x.count(&content.Rule{Index: 1, Direction: "upload", Action: "record", Name: "a"})
	for range 2 {
		x.count(&content.Rule{Index: 1, Direction: "upload", Action: content.Route, Name: "b"})
	}
	if len(x.ev.Matches) != 2 || x.ev.Matches[1].Count != 2 || routed != 1 {
		t.Errorf("%+v, %d", x.ev.Matches, routed)
	}
}

func TestMessageStart(t *testing.T) {
	m := Message{Text: "\n {\n\t\"a\":  1 }\n" + strings.Repeat("é", 500), Data: []byte{1}}.Start()
	if !strings.HasPrefix(m.Text, `{ "a": 1 } é`) || !strings.HasSuffix(m.Text, "é…") || len([]rune(m.Text)) != startMax+1 || m.Data != nil {
		t.Errorf("%d %q", len([]rune(m.Text)), m.Text)
	}
	// A text is not cut within a letter.
	s := &side{most: textMax}
	if got := s.message(true, []byte("a"+strings.Repeat("é", textMax)), false); !got.Cut || len(got.Text) != textMax-1 {
		t.Errorf("%d", len(got.Text))
	}
}

func TestIsText(t *testing.T) {
	for s, want := range map[string]bool{"": false, "{\"a\":\t1}\r\n": true, "é": true, "\xff": false, "a\x00": false, "\x1b[0m": false} {
		if content.IsText([]byte(s), false) != want {
			t.Errorf("%q", s)
		}
	}
	if !content.IsText([]byte("aé")[:2], true) || content.IsText([]byte("aé")[:2], false) {
		t.Error("cut within a letter")
	}
}

// The body of a blocked switch of protocols is the connection: nothing waits
// for what the site says on it.
func TestBlockedSocket(t *testing.T) {
	free := uint64(1 << 40)
	h, _ := stored(t, &free)
	h.KeepUpTo(-1)
	x := Begin(Options{Hub: h, Host: "a.test", Rules: compile([]content.Rule{{Direction: "download", Where: "whole", Action: "block"}})})
	req, _ := http.NewRequest("GET", "https://a.test/ws", nil)
	req.Header = http.Header{"Upgrade": {"websocket"}}
	x.Request(req, "a.test")
	body := &fakeSite{Reader: strings.NewReader("")}
	r := &http.Response{StatusCode: 101, Header: http.Header{"Upgrade": {"websocket"}, "Content-Type": {"text/plain"}}, Body: body}
	if !x.Response(r, "a.test") {
		t.Fatal("not blocked")
	}
	if _, taken := r.Body.(*Taken); taken {
		t.Error("the connection is read as a body")
	}
	if e, _ := h.Event(x.ev.ID); !e.Done || e.WebSocket {
		t.Errorf("%+v", e)
	}
}

func TestLongMessages(t *testing.T) {
	free := uint64(1 << 40)
	h, _ := stored(t, &free)
	long := strings.Repeat("ä", 150<<10) // 300 KB
	for most, want := range map[int64]int{0: textMax, 1: textMax, 100 << 10: 100 << 10, 1 << 20: heldMax, -1: heldMax} {
		h.KeepUpTo(most)
		x := Begin(Options{Hub: h, Host: "a.test"})
		s := &side{x: x, host: "a.test", dir: "download"}
		if s.Mode(websock.Text); !s.keep {
			t.Fatal("not kept")
		}
		s.Size(len(long), true)
		s.Piece(websock.Text, []byte(long), true)
		e, _ := h.Event(x.ev.ID)
		if len(e.Messages) != 1 || len(e.Messages[0].Text) != want || !e.Messages[0].Cut || e.Messages[0].Size != int64(len(long)) {
			t.Errorf("%d: %d messages, %+v", most, len(e.Messages), e.Messages[0].Start())
		}
	}
}
