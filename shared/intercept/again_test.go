package intercept

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/inspect"
)

// asked is a Way that notes where it is asked to connect to.
type asked struct {
	h     *hides
	names []string
}

func (a *asked) Dial(_ context.Context, _ config.App, name string, _ uint16) (net.Conn, Led, error) {
	a.names = append(a.names, name)
	c, err := net.Dial("tcp", a.h.s.ln.Addr().String())
	return tap{c, a.h}, Led{}, err
}

func (a *asked) Asker(_ config.App, name string) Ask {
	return func(context.Context, string, []byte) []byte { a.names = append(a.names, "? "+name); return nil }
}

// A request of a connection whose name the app hid itself goes the way of that
// connection again, hidden as well, and nobody is asked about the name, however
// often it is sent. With another site in its address it is looked up.
func TestSentAgainHidden(t *testing.T) {
	k, old := echKey(t, 1, publicName), echKey(t, 2, publicName)
	own := []tls.EncryptedClientHelloKey{k}
	for _, c := range []struct {
		name string
		r    Request
		urls []string // sent one after the other, each from the one before
		seen int      // hidden connections at the end
		err  bool     // the last is refused
		asks string   // the first name asked for
	}{
		{name: "its key", r: Request{keys: own, list: configList(k)}, urls: []string{"", ""}, seen: 2},
		{name: "an older key", r: Request{keys: own, list: configList(old)}, urls: []string{""}, seen: 1},
		{name: "no key", r: Request{keys: own}, urls: []string{""}},
		{name: "a dot", r: Request{keys: own, list: configList(k)}, urls: []string{"https://" + secretName + "./", ""}, seen: 2},
		{name: "letters", r: Request{keys: own, list: configList(k)}, urls: []string{"https://SECRET.example/", ""}, seen: 2},
		{name: "another port", r: Request{keys: own, list: configList(k)}, urls: []string{"https://" + secretName + ":8443/"}, err: true},
		{name: "another site", r: Request{keys: own, list: configList(k)}, urls: []string{"https://" + publicName + "/"}, asks: publicName},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHides(t, newSite(t, nil, k), everywhere{})
			h.Hub.SetContent(true)
			h.Hub.After(0)
			way := &asked{h: h}
			later := 0
			c.r.Later = func(context.Context) (net.Conn, Ask, error) {
				later++
				conn, err := net.Dial("tcp", h.s.ln.Addr().String())
				return tap{conn, h}, nil, err
			}
			x := inspect.Begin(inspect.Options{Hub: &h.Hub, App: h.app, Host: secretName, Way: ways{quiet: quietOf(c.r)}})
			req, _ := http.NewRequest("GET", "https://"+secretName+"/", nil)
			x.Request(req, secretName)
			x.Finish(nil)
			id := h.Hub.After(0).Events[0].ID
			for i, u := range c.urls {
				d, err := h.Hub.Draft(id)
				if err != nil {
					t.Fatal(err)
				}
				if u != "" {
					d.URL = u
				}
				if id, err = h.Send(d, way, func(o *inspect.Options) { o.Client = "a" }); (err != nil) != (c.err && i == len(c.urls)-1) {
					t.Fatal(err)
				}
				for end := time.Now().Add(5 * time.Second); err == nil; time.Sleep(time.Millisecond) {
					if e, _ := h.Hub.Event(id); e.Done {
						if e.Client != "a" {
							t.Error("more is not asked")
						}
						break
					} else if time.Now().After(end) {
						t.Fatal("no end")
					}
				}
			}
			if c.asks != "" {
				if len(way.names) == 0 || way.names[0] != c.asks {
					t.Fatalf("%q", way.names)
				}
				return
			}
			hidden := 0
			for _, s := range h.s.states() {
				if s.ECHAccepted && s.ServerName == secretName {
					hidden++
				}
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if len(way.names) != 0 || hidden != c.seen || later < hidden || bytes.Contains(h.sent.Bytes(), []byte(secretName)) {
				t.Fatalf("asked %q, %d hidden of %d", way.names, hidden, later)
			}
		})
	}
}

func TestQuietOf(t *testing.T) {
	for _, c := range []struct {
		r    Request
		want bool
	}{{Request{Seen: true, Dst: "192.0.2.9:443"}, false}, {Request{}, false}, {Request{Dst: "192.0.2.9:443"}, true},
		{Request{Seen: true, keys: []tls.EncryptedClientHelloKey{{}}}, true}} {
		if q := quietOf(c.r); (q != nil) != c.want || q != nil && q.hidden != (c.r.keys != nil) {
			t.Errorf("%+v: %+v", c.r, q)
		}
	}
}

// A request that waited until its connection had ended: nobody is asked about
// the site unless the policies of now let a connection go there, and then on
// its way.
func TestReopenAsksLater(t *testing.T) {
	h := newRig(t, newSite(t, nil), everywhere{})
	was, now, closed := 0, 0, 0
	no := errors.New("blocked")
	r := Request{App: h.app, Name: secretName, Ask: func(context.Context, string, []byte) []byte { was++; return nil }}
	r.Later = func(context.Context) (net.Conn, Ask, error) { return nil, nil, no }
	if _, err := h.reopen(t.Context(), r, "http/1.1", "", false); !errors.Is(err, no) || was != 0 {
		t.Fatalf("%v, asked %d times", err, was)
	}
	r.Later = func(context.Context) (net.Conn, Ask, error) {
		c, err := net.Dial("tcp", h.s.ln.Addr().String())
		return closing{c, &closed}, func(context.Context, string, []byte) []byte { now++; return nil }, err
	}
	c, err := h.reopen(t.Context(), r, "http/1.1", "", false)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if was != 0 || now == 0 || closed != 1 {
		t.Errorf("asked %d times as before and %d as now, %d closed", was, now, closed)
	}
	// A site whose name cannot be hidden: the connection is not used.
	if err := h.Configure(everywhere{On: true, Sites: []string{"**.example"}, ECHOnly: true}.with(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.reopen(t.Context(), r, "http/1.1", "", false); err == nil || closed != 2 {
		t.Errorf("%v, %d closed", err, closed)
	}
}

type closing struct {
	net.Conn
	n *int
}

func (c closing) Close() error {
	*c.n++
	return c.Conn.Close()
}
