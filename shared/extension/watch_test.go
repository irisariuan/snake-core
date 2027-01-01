package extension

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

const watched = `
// @storage
// @shared ads
// @network a.example
// @message to other
function connection(c) {
  if (c.names[0] === "bad.example") throw new Error("no");
  storage.set("seen", String(+(storage.get("seen") ?? 0) + 1));
  if (c.names[0] === "do.example") {
    shared("ads").set("a", "1");
    network.send("https://a.example/x");
    send("other", "hi");
  }
  return c.names[0] === "yes.example" ? true : c.names[0] === "block.example" ? "block" : c.names[0] === "word.example" ? "home" : "";
}
function request(r) {
  if (r.url.endsWith("/block")) return "block";
  if (r.url.endsWith("/reply")) return reply({ body: "x" });
  if (r.url.endsWith("/bad")) throw new Error("no");
  if (r.url.endsWith("/same")) return;
  r.headers.b = "2"; delete r.headers.a; r.body += "!";
}`

func TestWatch(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		h.Carry(func(context.Context, Order) (Arrival, error) { t.Error("it asked a site"); return Arrival{}, nil })
		s, other := open("w", watched), open("other", "// @message from w\n// @shared ads\nfunction message() { log('got') }\nfunction connection() { return shared('ads').get('a') ?? 'none' }")
		s.Watch = true
		h.Set([]Source{s, other})
		log := func() string {
			var out []string
			for _, l := range h.Log("w") {
				out = append(out, l.Text)
			}
			h.ClearLog("w")
			return strings.Join(out, "\n")
		}
		for site, want := range map[string]string{
			"yes.example": "would take yes.example:443 by app", "block.example": "would block block.example:443 by app",
			"word.example": `would say "home" to word.example:443 by app`, "no.example": "", "bad.example": "line 7: Error: no",
			"do.example": "would set the value a in a storage that others read\nwould send a message to other\nwould ask GET https://a.example/x",
		} {
			v, err := h.Connection("w", Connection{Names: []string{site}, Port: 443, App: "app"})
			if got := log(); err != nil || !reflect.DeepEqual(v, Verdict{}) || got != want {
				t.Errorf("%s: %+v %v %q", site, v, err, got)
			}
		}
		if v, err := h.Look("w", Connection{Names: []string{"block.example"}}); err != nil || v.Block || log() != "" {
			t.Errorf("look: %+v %v", v, err)
		}
		if got := say(t, h, "other", ""); got != "none" || len(h.Log("other")) != 0 {
			t.Errorf("others got %q %v", got, h.Log("other"))
		}
		if h.Storage("own/w").Values["seen"] == "" {
			t.Error("its own values are gone")
		}
		body := "text"
		for path, want := range map[string]string{
			"block": "would block the request GET https://b.example/block", "reply": "would answer the request GET https://b.example/reply itself, with status 200",
			"same": "", "bad": "line 19: Error: no", "x": "would change headers.a, headers.b, body of the request GET https://b.example/x",
		} {
			m := Message{URL: "https://b.example/" + path, Method: "GET", Headers: map[string][]string{"a": {"1"}}, Body: &body}
			c, err := h.Request("w", m)
			if got := log(); err != nil || c.Block || c.Reply || c.Message.Body != nil || c.Message.URL != m.URL || len(c.Message.Headers) != 1 || got != want {
				t.Errorf("%s: %+v %v %q", path, c, err, got)
			}
		}
		if h.Shut("w") || len(h.Marks()[pages])+len(h.Marks()["shared/ads"]) > 0 {
			t.Errorf("%v %v", h.Shut("w"), h.Marks())
		}

		// Three failures in a row: it rests, and still changes nothing.
		for range 4 {
			if _, err := h.Connection("w", Connection{Names: []string{"bad.example"}}); err != nil {
				t.Error(err)
			}
		}
		if h.State("w").Paused.IsZero() {
			t.Error("not paused")
		}

		s.Watch = false
		h.Set([]Source{s, other})
		if v, err := h.Request("w", Message{URL: "https://b.example/block", Method: "GET"}); err == nil && !v.Block {
			t.Errorf("it goes on watching: %+v", v)
		}
	})
}

// Others that use a shared storage at the same time see nothing of one that
// watches, and lose nothing.
func TestWatchShared(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		w := open("w", "// @shared ads\nfunction connection() { shared('ads').set('secret', '1'); shared('ads').set('n', '-1') }")
		w.Watch = true
		b := open("b", "// @shared ads\nfunction request() { const s = shared('ads'); if (s.get('secret')) throw new Error('seen'); s.set('n', String(+(s.get('n') ?? 0) + 1)) }")
		b.Told = []Mark{{KnowsContents, "b"}}
		h.Set([]Source{w, b})
		done := make(chan bool)
		go func() {
			defer close(done)
			for range 200 {
				h.Connection("w", Connection{})
			}
		}()
		for range 200 {
			if _, err := h.Request("b", Message{URL: "https://a.example/"}); err != nil {
				t.Error(err)
				break
			}
		}
		<-done
		if got := h.Storage("shared/ads").Values; got["n"] != "200" || len(got) != 1 {
			t.Errorf("%v", got)
		}
	})
}

// What one that watched did not store is not known to others when it is
// switched off meanwhile.
func TestWatchSharedGone(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		w := open("w", "// @shared ads\nfunction connection() { }")
		w.Watch = true
		h.Set([]Source{w, open("b", "// @shared ads\nfunction connection() { }")})
		id, one := h.have["w"].id, "1"
		h.tells(h.have["w"], OnConnection)
		h.Set([]Source{open("b", "// @shared ads\nfunction connection() { }")})
		for _, aside := range []bool{true, false} {
			h.commit(id, deeds{Writes: []Write{{Area: "shared/ads", Name: "n", Value: &one, aside: aside}}})
			if knows := len(h.have["b"].knows) > 0; knows == aside {
				t.Errorf("aside %v: %v", aside, h.have["b"].knows)
			}
		}
	})
}
