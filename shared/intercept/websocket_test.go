package intercept

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/inspect"
)

// echo is a site that sends back what it gets, and compresses if it may.
func echo(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionContextTakeover, CompressionThreshold: 1})
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(-1)
	for {
		kind, b, err := c.Read(r.Context())
		if err != nil || c.Write(r.Context(), kind, b) != nil {
			return
		}
	}
}

type talk struct {
	*testing.T
	c *websocket.Conn
}

// As a browser does, it says which protocol it speaks.
func dialEcho(t *testing.T, r *rig, path string) talk { return dialWith(t, r, path, "http/1.1") }

func dialWith(t *testing.T, r *rig, path string, alpn ...string) talk {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
		return tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "example.com", RootCAs: r.trusted(), NextProtos: alpn})
	}}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "https://example.com"+path, &websocket.DialOptions{HTTPClient: client,
		CompressionMode: websocket.CompressionContextTakeover, CompressionThreshold: 1})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadLimit(-1)
	t.Cleanup(func() { c.CloseNow() })
	return talk{t, c}
}

func (k talk) say(kind websocket.MessageType, text string) {
	k.Helper()
	if err := k.c.Write(context.Background(), kind, []byte(text)); err != nil {
		k.Fatal(err)
	}
}

func (k talk) hear(want string) {
	k.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, b, err := k.c.Read(ctx); err != nil || string(b) != want {
		k.Fatalf("%v %.100q, want %.100q", err, b, want)
	}
}

// until waits for what the viewer is to show.
func until(t *testing.T, h *inspect.Hub, ok func(inspect.Event) bool) inspect.Event {
	t.Helper()
	var ev inspect.Event
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if l := h.After(0).Events; len(l) > 0 {
			if ev, _ = h.Event(l[len(l)-1].ID); ok(ev) {
				return ev
			}
		}
	}
	t.Fatalf("the viewer has %+v", ev)
	return ev
}

func texts(ev inspect.Event) []string {
	var out []string
	for _, m := range ev.Messages {
		s := "<"
		if m.Sent {
			s = ">"
		}
		if s += m.Text; m.Blocked {
			s += " (blocked)"
		}
		if m.Edited {
			s += " (edited)"
		}
		out = append(out, s)
	}
	return out
}

func TestWebSocketMessages(t *testing.T) {
	text := websocket.MessageText
	rules := func(lines ...string) config.MITM {
		return config.MITM{On: true, SiteRules: append([]string{"example.com"}, lines...)}
	}
	r, _ := rulesRig(t, []string{"http/1.1"}, rules(
		"drop[in=upload;part=message]:example.com;text:secret",
		"replace[part=message]:example.com;text:moon;to:sun",
		"remove[in=upload;part=message]:example.com/chat;text:please",
		"record[part=message]:example.com;text:hello",
		"replace:example.com;text:hello;to:\"a body has this\"", // not for messages
	), echo)
	h := &r.Hub
	k := dialEcho(t, r, "/chat")
	k.say(text, "hello moon")
	k.hear("hello sun")
	k.say(text, "a secret")
	k.say(text, "go on please")
	k.hear("go on ")
	k.say(websocket.MessageBinary, "text as binary: moon")
	k.hear("text as binary: sun")
	k.say(websocket.MessageBinary, "\x00moon")
	k.hear("\x00moon")

	// Nothing was kept: contents are off. The counts are there.
	ev := until(t, h, func(e inspect.Event) bool { return e.MsgsRecv == 4 })
	if len(ev.Messages) != 0 || !ev.WebSocket || ev.Done || ev.Status != 101 || ev.MsgsSent != 5 || ev.MsgsBlocked != 1 || ev.Blocked != "" || !ev.Edited {
		t.Fatalf("%+v", ev)
	}
	count := map[string]int{}
	for _, m := range ev.Matches {
		count[m.Direction+" "+m.Action] += m.Count
	}
	if count["upload block"] != 1 || count["download replace"] != 2 || count["upload replace"] != 1 || count["upload record"] != 1 || count["download record"] != 1 {
		t.Errorf("%v", count)
	}

	// Switched on while it is open: from here on they are kept.
	h.SetContent(true)
	k.say(text, "secret 2")
	k.say(text, "the moon")
	k.hear("the sun")
	k.say(websocket.MessageBinary, "\x01\x02")
	k.hear("\x01\x02")
	ev = until(t, h, func(e inspect.Event) bool { return len(e.Messages) == 5 })
	if got := texts(ev); !slices.Equal(got, []string{">secret 2 (blocked)", ">the moon", "<the sun (edited)", ">", "<"}) {
		t.Errorf("%q", got)
	}
	if m := ev.Messages[4]; m.Kind != "binary" || string(m.Data) != "\x01\x02" || m.Size != 2 || m.N != 14 {
		t.Errorf("%+v", m)
	}
	// Cleared, it comes back with the next one.
	h.Clear()
	k.say(text, "again")
	k.hear("again")
	ev = until(t, h, func(e inspect.Event) bool { return len(e.Messages) == 2 })
	if ev.Path != "/chat" {
		t.Errorf("%+v", ev)
	}
	// Switched off, it is gone.
	h.SetContent(false)
	if ev, _ = h.Event(ev.ID); len(ev.Messages) != 0 {
		t.Errorf("%+v", ev)
	}

	// New rules are for the next message.
	long := strings.Repeat("0123456789", 60_000)
	if err := r.Configure(rules("replace[part=message]:example.com;text:again;to:\"once more\""), nil); err != nil {
		t.Fatal(err)
	}
	h.SetContent(true)
	k.say(text, "secret again")
	k.hear("secret once more")
	k.say(text, "again"+long)
	k.hear("once more" + long)
	ev = until(t, h, func(e inspect.Event) bool { return len(e.Messages) == 4 })
	if m := ev.Messages[3]; !m.Cut || len(m.Text) != 64<<10 || m.Size != int64(len(long)+5) || !m.Edited {
		t.Errorf("%d of %d %v", len(m.Text), m.Size, m.Cut)
	}
	_ = k.c.Close(4001, "bye")
	ev = until(t, h, func(e inspect.Event) bool { return e.Done })
	if m := ev.Messages[4]; m.Kind != "close" || m.Code != 4001 || m.Text != "bye" || !m.Sent {
		t.Errorf("%+v", m)
	}
}

// Many programs do not say that they speak HTTP.
func TestWebSocketWithoutALPN(t *testing.T) {
	r, _ := rulesRig(t, []string{"http/1.1"}, config.MITM{On: true, SiteRules: []string{"example.com",
		"replace[part=message]:example.com;text:moon;to:sun"}}, echo)
	k := dialWith(t, r, "/")
	k.say(websocket.MessageText, "the moon")
	k.hear("the sun")
}

// An app may connect ahead of time and only speak much later, and a rule may
// come in between.
func TestWebSocketWithoutALPNLater(t *testing.T) {
	r, _ := rulesRig(t, []string{"http/1.1"}, config.MITM{On: true, SiteRules: []string{"example.com"}}, echo)
	c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "example.com", RootCAs: r.trusted()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(50 * time.Millisecond)
	if err := r.Configure(config.MITM{On: true, Domains: []string{"*"}, SiteRules: []string{"example.com", `fake:example.com;body:"from Snake"`}}, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	if b, err := io.ReadAll(c); err != nil || !strings.HasSuffix(string(b), "from Snake") {
		t.Fatalf("%q %v", b, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.strikes); n != 0 {
		t.Errorf("%d strikes", n)
	}
}

// Without contents and rules the messages are counted all the same.
func TestWebSocketCounts(t *testing.T) {
	r, _ := rulesRig(t, []string{"http/1.1"}, config.MITM{On: true, SiteRules: []string{"example.com"}}, echo)
	r.Hub.After(0)
	k := dialEcho(t, r, "/")
	for range 2 {
		k.say(websocket.MessageText, "abc")
		k.hear("abc")
	}
	until(t, &r.Hub, func(e inspect.Event) bool {
		return e.MsgsSent == 2 && e.MsgsRecv == 2 && e.Sent == 6 && len(e.Messages) == 0 && !e.Done
	})
}

// raw answers the handshake with these headers and then says "secret".
func raw(header string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := http.NewResponseController(w).Hijack()
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"+header+"\r\n\x81\x06secret\x81\x02ok")
		_, _ = io.Copy(io.Discard, c)
	}
}

// byHand sends a request by hand and returns what comes until upTo or the end.
func byHand(t *testing.T, r *rig, header, upTo string) string {
	t.Helper()
	c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "example.com", RootCAs: r.trusted(), NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if header != "" {
		header = "Connection: Upgrade\r\n" + header
	}
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: example.com\r\n"+header+"\r\n")
	var got []byte
	for b := make([]byte, 1024); upTo == "" || !strings.HasSuffix(string(got), upTo); {
		n, err := c.Read(b)
		if got = append(got, b[:n]...); err != nil {
			if upTo != "" {
				t.Fatalf("%v after %q", err, got)
			}
			break
		}
	}
	return string(got)
}

// A site cannot get around the rules with an extension nobody offered it.
func TestWebSocketExtensionNotOffered(t *testing.T) {
	r, _ := rulesRig(t, []string{"http/1.1"}, config.MITM{On: true, SiteRules: []string{"example.com",
		"drop[part=message]:example.com;text:secret"}}, raw("Upgrade: websocket\r\nSec-WebSocket-Extensions: permessage-deflate\r\n"))
	got := byHand(t, r, "Upgrade: websocket\r\nSec-WebSocket-Extensions: permessage-deflate\r\n", "\x81\x02ok")
	if strings.Contains(got, "secret") || strings.Contains(got, "deflate") {
		t.Errorf("%q", got)
	}
}

// One that nobody asked for ends in the live view too.
func TestWebSocketNotAskedFor(t *testing.T) {
	r, _ := rulesRig(t, []string{"http/1.1"}, config.MITM{On: true, SiteRules: []string{"example.com"}}, raw("Upgrade: websocket\r\n"))
	r.Hub.After(0)
	byHand(t, r, "", "")
	until(t, &r.Hub, func(e inspect.Event) bool { return e.Done && !e.WebSocket })
}

// Lines that write into a body do the same with a message of part=message.
func TestWebSocketFields(t *testing.T) {
	r, _ := rulesRig(t, []string{"http/1.1"}, config.MITM{On: true, SiteRules: []string{"example.com",
		"append[in=upload;part=message]:example.com;field:tags;value:new",
		"replace[part=message;status=101;method=GET]:example.com;field:user.name;to:Bob",
		"remove[part=message]:example.com;field:id",
		"append[part=message]:example.com;body:!",
		"append:example.com;body:\"not in messages\"",
		"replace[part=message;method=POST]:example.com;field:user.name;to:never",
	}}, echo)
	k := dialEcho(t, r, "/")
	k.say(websocket.MessageText, `{"id":1,"user":{"name":"Al"},"tags":["a"]}`)
	k.hear(`{"user":{"name":"Bob"},"tags":["a","new"]}!`)
	k.say(websocket.MessageText, "no JSON")
	k.hear("no JSON!")
	k.say(websocket.MessageBinary, "\x00\x01")
	k.hear("\x00\x01")
	// Nothing is added behind the start of one that is too long to hold.
	long := strings.Repeat("0123456789", 60_000)
	k.say(websocket.MessageText, long)
	k.hear(long)
}

// One that is open ends when its site is not to be intercepted any more: it
// would go on for hours.
func TestWebSocketEndsWithInterception(t *testing.T) {
	r, _ := rulesRig(t, []string{"http/1.1"}, config.MITM{On: true, SiteRules: []string{"example.com", "record:example.com"}}, echo)
	k := dialEcho(t, r, "/")
	k.say(websocket.MessageText, "x")
	k.hear("x")
	if err := r.Configure(config.MITM{On: true, SiteRules: []string{"other.test"}}, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := k.c.Read(ctx); err == nil || ctx.Err() != nil {
		t.Errorf("still open: %v", err)
	}
}
