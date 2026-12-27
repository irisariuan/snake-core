package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

func TestBrowserPages(t *testing.T) {
	d, call := controlDaemon(t, browserConfig())
	d.eng.Set(decide.New(d.Config(), nil), nil)
	get := func(method, path, body string, to any) {
		t.Helper()
		if code, b := call(method, path, body); code != http.StatusOK || json.Unmarshal([]byte(b), to) != nil {
			t.Fatalf("%s %s: %d %s", method, path, code, b)
		}
	}
	report := func(q string) (v BrowserView) {
		t.Helper()
		get("POST", "/v1/browser", q, &v)
		return v
	}
	report(`{"do":"report","app":"/b","pages":[{"page":"a.example","servers":[
		{"name":"cdn.example","ip":"203.0.113.9","count":2},
		{"name":"example.org","count":1,"error":"net::ERR_CONNECTION_RESET"},
		{"name":"a.example","count":1},{"name":"a b","count":1},{"name":"none.example"}]},
		{"page":"https://a.example/secret","servers":[{"name":"a.example","count":1}]},{"page":"empty.example"}]}`)
	report(`{"do":"report","app":"/b","pages":[{"page":"b.example","servers":[{"name":"b.example","count":1}]}]}`)
	report(`{"do":"report","app":"/b","pages":[{"page":"a.example","servers":[{"name":"cdn.example","count":3}]}]}`)

	var l BrowserPages
	get("GET", "/v1/browser/pages", "", &l)
	if len(l.Pages) != 2 || l.Pages[0].Page != "a.example" || l.Pages[0].Servers != 3 || l.Pages[0].Failed != 1 || l.Pages[0].App.Path != "/b" || l.Full {
		t.Fatalf("pages: %+v", l)
	}
	var v BrowserPageView
	get("GET", fmt.Sprintf("/v1/browser/pages/%d", l.Pages[0].ID), "", &v)
	if len(v.Asked) != 3 || v.Asked[0].Name != "a.example" || v.Asked[1].Name != "example.org" || v.Asked[1].Policy != "P1" || v.Asked[1].PolicyID != 1 ||
		v.Asked[2].Count != 5 || v.Asked[2].IP != "203.0.113.9" || v.Asked[2].State != WayDirect {
		t.Errorf("page: %+v", v)
	}
	// It was answered since.
	report(`{"do":"report","app":"/b","pages":[{"page":"a.example","servers":[{"name":"example.org","count":1}]}]}`)
	get("GET", "/v1/browser/pages", "", &l)
	if l.Pages[0].Failed != 0 {
		t.Errorf("still failed: %+v", l.Pages[0])
	}
	get("DELETE", "/v1/browser/pages", "", &l)
	if len(l.Pages) != 0 {
		t.Errorf("not cleared: %+v", l)
	}
	if code, _ := call("GET", "/v1/browser/pages/1", ""); code != http.StatusNotFound {
		t.Errorf("a page that is gone: %d", code)
	}
}

func TestBrowserPagesAreBounded(t *testing.T) {
	var b browserPages
	for i := range pagesKept + 5 {
		p := BrowserPage{Page: fmt.Sprintf("p%d.example", i)}
		for j := range serversKept + 5 {
			p.Servers = append(p.Servers, BrowserServer{Name: fmt.Sprintf("s%d.example", j), Count: 1, Error: strings.Repeat("x", 1000)})
		}
		b.report("", []BrowserPage{p}, false)
	}
	l := b.lines()
	if len(l.Pages) != pagesKept || l.Pages[0].Servers != serversKept || l.Pages[pagesKept-1].Page != "p5.example" || len(b.list[0].servers[0].Error) != browserWord {
		t.Errorf("%d pages, %+v", len(l.Pages), l.Pages[0])
	}
}

// Full requests are taken only while live traffic is open, and only the
// switch in the apps opens it: reports do not keep it open.
func TestBrowserRequests(t *testing.T) {
	d, call := controlDaemon(t, config.Default())
	now := time.Now().UnixMilli()
	q := fmt.Sprintf(`{"do":"report","full":true,"app":"/b","requests":[
		{"time":%d,"took":7,"method":"GET","url":"https://a.example/x?y=1#z","kind":"image","page":"p.example","status":200},
		{"time":%d,"method":"GET","url":"file:///etc/passwd"}]}`, now, now)
	if _, b := call("POST", "/v1/browser", q); strings.Contains(b, "live") {
		t.Errorf("closed: %s", b)
	}
	hub := &d.mitm.Hub
	if n := len(hub.After(0).Events); n != 0 {
		t.Errorf("%d kept while closed", n)
	}
	hub.SetContent(true)
	hub.After(0)
	if _, b := call("POST", "/v1/browser", q); !strings.Contains(b, `"live":true`) {
		t.Errorf("open: %s", b)
	}
	evs := hub.After(0).Events
	if len(evs) != 1 {
		t.Fatalf("events: %+v", evs)
	}
	e := evs[0]
	if e.Host != "a.example" || e.Path != "/x?y=1" || e.Status != 200 || e.Browser == nil || e.Browser.Page != "p.example" || e.Browser.Kind != "image" || e.HasContent {
		t.Errorf("event: %+v", e)
	}
	// Without the second switch nothing is taken.
	call("POST", "/v1/browser", strings.Replace(q, `"full":true`, `"full":false`, 1))
	if n := len(hub.After(0).Events); n != 1 {
		t.Errorf("%d kept without the switch", n)
	}
	hub.SetContent(false)
	if _, b := call("POST", "/v1/browser", q); strings.Contains(b, "live") || len(hub.After(0).Events) != 0 {
		t.Errorf("closed again: %s", b)
	}
}

func TestBrowserNames(t *testing.T) {
	var b browserPages
	b.report("/b", []BrowserPage{{Page: "p.example", Servers: []BrowserServer{
		{Name: "one.example", IP: "203.0.113.1", Count: 1},
		{Name: "two.example", IP: "203.0.113.2", Count: 1}, {Name: "other.org", IP: "203.0.113.2", Count: 1},
	}}}, false)
	r := func(app config.App, dst, name string) engine.Record {
		return engine.Record{App: app, Dst: dst, Name: name}
	}
	recs := []engine.Record{
		r(config.App{Path: "/b"}, "203.0.113.1:443", ""),
		r(config.App{Path: "/helper", Parents: []string{"/b"}}, "203.0.113.1:443", ""),
		r(config.App{Path: "/b"}, "203.0.113.1:443", "known.example"),
		r(config.App{Path: "/b"}, "203.0.113.2:443", ""), // of two owners
		r(config.App{Path: "/c"}, "203.0.113.1:443", ""), // another program
	}
	b.name(recs)
	for i, want := range []string{"one.example", "one.example", "known.example", "", ""} {
		if recs[i].Name != want {
			t.Errorf("record %d: %q, want %q", i, recs[i].Name, want)
		}
	}
	recs[1].Error = "no tunnel is up"
	if got := whyFailed(recs[:2], "/b", keptServer{addr: netip.MustParseAddr("203.0.113.1")}); got != "" {
		// named by now, so the address alone does not count
		t.Errorf("by address: %q", got)
	}
	if got := whyFailed(recs[:2], "/b", keptServer{BrowserServer: BrowserServer{Name: "one.example"}}); got != "no tunnel is up" {
		t.Errorf("by name: %q", got)
	}
}

func TestBrowserFullIsPerBrowser(t *testing.T) {
	var b browserPages
	b.report("/chrome", nil, true)
	b.report("/firefox", nil, false)
	if !b.lines().Full {
		t.Error("another browser's report switched it off")
	}
	b.report("/chrome", nil, false)
	if b.lines().Full {
		t.Error("still on")
	}
}

func TestBrowserPagesNotForControllers(t *testing.T) {
	d, _ := controlDaemon(t, config.Default())
	for _, q := range [][2]string{{"GET", "/v1/browser/pages"}, {"GET", "/v1/browser/pages/1"}, {"DELETE", "/v1/browser/pages"}} {
		w := httptest.NewRecorder()
		controlled(d.Handler()).ServeHTTP(w, httptest.NewRequest(q[0], q[1], nil))
		if w.Code != http.StatusForbidden {
			t.Errorf("%s %s: a controller got %d", q[0], q[1], w.Code)
		}
	}

	// Nor do they get a name that only the browser told.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
		}
	}()
	d.eng.TCP(netip.MustParseAddrPort("198.18.0.1:50000"), netip.MustParseAddrPort(l.Addr().String()), func() (net.Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}, func() {})
	d.pages.report("", []BrowserPage{{Page: "p.example", Servers: []BrowserServer{{Name: "told.example", IP: "127.0.0.1", Count: 1}}}}, false)
	for who, h := range map[string]http.Handler{"app": d.Handler(), "controller": controlled(d.Handler())} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/v1/records", nil))
		if got := strings.Contains(w.Body.String(), "told.example"); w.Code != http.StatusOK || got != (who == "app") {
			t.Errorf("%s: %d %s", who, w.Code, w.Body)
		}
	}
}
