package intercept

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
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

// A request of a connection whose name the app hid itself goes to the same
// address again, hidden as well, and nobody is asked about the name. With
// another site in its address it is looked up.
func TestSentAgainHidden(t *testing.T) {
	k, old := echKey(t, 1, publicName), echKey(t, 2, publicName)
	send := func(t *testing.T, r Request, address string) (*hides, *asked) {
		t.Helper()
		h := newHides(t, newSite(t, nil, k), config.MITM{})
		h.Hub.SetContent(true)
		h.Hub.After(0)
		x := inspect.Begin(inspect.Options{Hub: &h.Hub, App: h.app, Host: secretName, Way: *quietOf(r)})
		req, _ := http.NewRequest("GET", "https://"+secretName+"/", nil)
		x.Request(req, secretName)
		x.Finish(nil)
		d, err := h.Hub.Draft(h.Hub.After(0).Events[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		if address != "" {
			d.URL = address
		}
		way := &asked{h: h}
		id, err := h.Send(d, way)
		if err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			if e, _ := h.Hub.Event(id); e.Done {
				return h, way
			} else if time.Now().After(end) {
				t.Fatal("no end")
			}
		}
	}
	own := []tls.EncryptedClientHelloKey{k}
	for name, r := range map[string]Request{
		"its key":      {keys: own, list: configList(k), Dst: "192.0.2.9:443"},
		"an older key": {keys: own, list: configList(old), Dst: "192.0.2.9:443"},
	} {
		t.Run(name, func(t *testing.T) {
			h, way := send(t, r, "")
			for _, n := range way.names {
				if n != "192.0.2.9" {
					t.Fatalf("%q", way.names)
				}
			}
			s := h.s.states()
			if len(s) == 0 || !s[len(s)-1].ECHAccepted || s[len(s)-1].ServerName != secretName || bytes.Contains(h.sent.Bytes(), []byte(secretName)) {
				t.Fatalf("%d connections", len(s))
			}
		})
	}
	t.Run("no key", func(t *testing.T) {
		h, way := send(t, Request{keys: own, Dst: "192.0.2.9:443"}, "")
		if len(h.s.states()) != 0 || bytes.Contains(h.sent.Bytes(), []byte(secretName)) {
			t.Fatalf("%q", way.names)
		}
	})
	t.Run("not hidden", func(t *testing.T) { // but looked up in secret
		h, way := send(t, Request{Dst: "192.0.2.9:443"}, "")
		if s := h.s.states(); len(way.names) != 1 || way.names[0] != "192.0.2.9" || len(s) != 1 || s[0].ECHAccepted {
			t.Fatalf("%q %+v", way.names, s)
		}
	})
	t.Run("another site", func(t *testing.T) {
		_, way := send(t, Request{keys: own, list: configList(k), Dst: "192.0.2.9:443"}, "https://"+publicName+"/")
		if len(way.names) == 0 || way.names[0] != publicName {
			t.Fatalf("%q", way.names)
		}
	})
}

func TestQuietOf(t *testing.T) {
	at := netip.MustParseAddrPort("192.0.2.9:443")
	for _, c := range []struct {
		r    Request
		want bool
	}{{Request{Seen: true, Dst: at.String()}, false}, {Request{}, false}, {Request{Dst: at.String()}, true},
		{Request{Seen: true, Dst: at.String(), keys: []tls.EncryptedClientHelloKey{{}}}, true}} {
		if q := quietOf(c.r); (q != nil) != c.want || q != nil && (q.dst != at || q.hidden != (c.r.keys != nil)) {
			t.Errorf("%+v: %+v", c.r, q)
		}
	}
}
