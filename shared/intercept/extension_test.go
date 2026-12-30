package intercept

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/inspect"
)

// Extension lines on real connections.
func TestExtensionLines(t *testing.T) {
	code := map[string]string{
		"Both": `
			function request(r) {
				if (r.url.includes("/stop")) return "block";
				if (r.url.includes("/mine")) return reply({ status: 418, headers: { "x-from": "me" }, body: "<p>" + r.method });
				r.url = r.url.replace("/old", "/new?a=1");
				r.headers["x-new"] = "yes";
				delete r.headers.cookie;
				if (r.url.includes("/turn")) { r.method = "PUT"; r.body = "{\"b\":2}"; }
				else if (r.body) r.body = r.body.toUpperCase();
			}
			function answer(a) {
				if (a.url.includes("/secret")) return "block";
				if (a.url.includes("/empty")) { a.status = 204; return a; }
				if (a.url.includes("/gone")) { a.status = 200; a.body = "back"; return a; }
				a.headers["x-seen"] = String(a.status);
				if (a.body === null) a.headers["x-body"] = "none"; else a.body = a.body.replace("site", "SITE é");
			}`,
		"Answers": `function answer(a) { a.body += "!"; }`,
		"Bad":     `function request(r) { null.x; } function answer(a) { null.x; }`,
		"Other":   `function connection() { return true; }`,
	}
	site := func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/gone":
			w.WriteHeader(http.StatusNotFound)
			return
		case "/zip":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gz("a site"))
			return
		case "/raw":
			w.Header().Set("Content-Type", "image/png")
			_, _ = io.WriteString(w, "site\xff")
			return
		case "/long":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "site"+strings.Repeat("x", 300<<10))
			return
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "site")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=iso-8859-1")
		_, _ = io.WriteString(w, "site "+r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("X-New")+r.Header.Get("Cookie")+" "+string(b))
	}
	for _, proto := range []string{"h2", "http/1.1"} {
		lines := []string{
			"extension:example.com;run:both",
			"drop:example.com/new2",
			"extension:example.com/twice;run:Answers",
			"extension[onfail=block]:example.com/twice;run:Answers",
			"extension:example.com/bad;run:Bad",
			"extension[onfail=block]:example.com/worse;run:Bad",
			"extension[onfail=block;in=upload]:example.com/half;run:Answers",
			"extension[onfail=block]:example.com/none;run:Missing",
			"extension[onfail=block]:example.com/other;run:Other",
		}
		r, c := rulesRig(t, []string{proto}, everywhere{Sites: lines}, site)
		h := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
		t.Cleanup(h.Close)
		var all []extension.Source
		for n, code := range code {
			all = append(all, extension.Source{Name: n, Code: code, Allowed: true})
		}
		h.Set(all)
		r.Extensions = h
		r.Hub.After(0)
		if err := r.Configure(everywhere{On: true, Sites: lines}.with(nil)); err != nil {
			t.Fatal(err)
		}
		do := func(method, path, sent string) (*http.Response, string) {
			t.Helper()
			req, _ := http.NewRequest(method, "https://example.com"+path, strings.NewReader(sent))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Cookie", "secret")
			res, err := c.Do(req)
			if err != nil {
				t.Errorf("%s %s %s: %v", proto, method, path, err)
				return &http.Response{Header: http.Header{}}, ""
			}
			defer res.Body.Close()
			b := make([]byte, 400<<10)
			n, err := io.ReadAtLeast(res.Body, b, 1)
			if path != "/events" && err == nil {
				var more int
				more, err = io.ReadFull(res.Body, b[n:])
				n += more
			}
			if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
				t.Errorf("%s %s %s: %v", proto, method, path, err)
			}
			return res, string(b[:n])
		}
		for _, x := range []struct {
			method, path, sent string
			status             int
			want               string
		}{
			{"GET", "/old", "", 200, "SITE é GET /new?a=1 yes "},
			{"POST", "/x", "abc", 200, "SITE é POST /x yes ABC"},
			{"GET", "/turn", "", 200, `SITE é PUT /turn yes {"b":2}`},
			{"POST", "/mine", "abc", 418, "<p>POST"},
			{"POST", "/stop", "abc", 403, blockedText},
			{"GET", "/secret", "", 403, blockedText},
			{"GET", "/empty", "", 204, ""},
			{"GET", "/gone", "", 200, "back"},
			{"GET", "/zip", "", 200, "a SITE é"},
			{"GET", "/raw", "", 200, "site\xff"},
			{"GET", "/events", "", 200, "site"},
			{"GET", "/long", "", 200, "site" + strings.Repeat("x", 300<<10)},
			{"HEAD", "/x", "", 200, ""},
			{"GET", "/twice", "", 200, "SITE é GET /twice yes !!"},
			{"GET", "/bad", "", 200, "SITE é GET /bad yes "},
			{"GET", "/worse", "", 403, blockedText},
			{"GET", "/half", "", 403, blockedText},
			{"GET", "/none", "", 403, blockedText},
			{"GET", "/other", "", 403, blockedText},
		} {
			start := time.Now()
			res, got := do(x.method, x.path, x.sent)
			if res.StatusCode != x.status || got != x.want {
				t.Errorf("%s %s %s: %d %.80q, want %d %.80q", proto, x.method, x.path, res.StatusCode, got, x.status, x.want)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("%s %s: took %v", proto, x.path, d)
			}
			ct := res.Header.Get("Content-Type")
			switch x.path {
			case "/x":
				if res.Header.Get("X-Seen") != "200" || x.method == "POST" && ct != "text/plain; charset=utf-8" {
					t.Errorf("%s: %v", proto, res.Header)
				}
			case "/mine":
				if res.Header.Get("X-From") != "me" || !strings.HasPrefix(ct, "text/html") || res.Header.Get("X-Seen") != "" {
					t.Errorf("%s: %v", proto, res.Header)
				}
			case "/raw", "/long", "/events":
				if res.Header.Get("X-Body") != "none" {
					t.Errorf("%s: %s %v", proto, x.path, res.Header)
				}
			case "/zip":
				if res.Header.Get("Content-Encoding") != "" {
					t.Errorf("%s: %v", proto, res.Header)
				}
			}
		}
		for _, ev := range r.Hub.After(0).Events {
			has := func(problem, direction string) bool {
				return slices.ContainsFunc(ev.Matches, func(m inspect.Match) bool {
					return m.Action == "extension" && m.Direction == direction && strings.Contains(m.Problem, problem)
				})
			}
			switch ev.Path {
			case "/mine":
				if !ev.Faked || !ev.Edited {
					t.Errorf("%+v", ev)
				}
			case "/bad", "/worse":
				if !has("line 1", "upload") || (ev.Blocked == "upload") != (ev.Path == "/worse") {
					t.Errorf("%+v", ev)
				}
			case "/half":
				if !has("no function request", "upload") {
					t.Errorf("%+v", ev)
				}
			case "/secret":
				if ev.Blocked != "download" {
					t.Errorf("%+v", ev)
				}
			}
		}
	}
}

// extensionRig is a rig whose extension Guard has this code.
func extensionRig(t *testing.T, proto, code string, allowed bool, site http.HandlerFunc, lines ...string) (*rig, *http.Client, *extension.Host) {
	t.Helper()
	r, c := rulesRig(t, []string{proto}, everywhere{Sites: lines}, site)
	limits := extension.Phone
	limits.Start, limits.Message = 5*time.Second, 5*time.Second // with -race it takes long
	h := extension.NewHost(extension.NewLocal(limits), limits, nil)
	t.Cleanup(h.Close)
	h.Set([]extension.Source{{Name: "Guard", Code: code, Allowed: allowed}})
	r.Extensions = h
	r.Hub.After(0)
	if err := r.Configure(everywhere{On: true, Sites: lines}.with(nil)); err != nil {
		t.Fatal(err)
	}
	return r, c, h
}

func statusOf(t *testing.T, c *http.Client, req *http.Request) (int, string) {
	t.Helper()
	res, err := c.Do(req)
	if err != nil {
		t.Errorf("%s %s: %v", req.Method, req.URL, err)
		return 0, ""
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Errorf("%s %s: %v", req.Method, req.URL, err)
	}
	return res.StatusCode, string(b)
}

const guard = `function request(r) { if (r.body !== null && r.body.includes("bad")) return "block"; } function answer(a) { if (a.body !== null && a.body.includes("bad") || a.url.endsWith("/ads")) return "block"; }`

// Many messages at once do not get past an extension, and a site cannot make
// it pause.
func TestExtensionGuards(t *testing.T) {
	for _, proto := range []string{"h2", "http/1.1"} {
		var reached atomic.Int64 // uploads
		_, c, h := extensionRig(t, proto, guard, true, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			switch r.URL.Path {
			case "/up":
				_, _ = io.ReadAll(r.Body)
				reached.Add(1)
			case "/999":
				w.WriteHeader(999)
			case "/header":
				w.Header().Set(strings.Repeat("x", 262), "1")
			case "/zip":
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write(gz(strings.Repeat("x", 250<<10) + "bad"))
				return
			case "/some":
				_, _ = io.WriteString(w, strings.Repeat("x", 30<<10))
			case "/slow":
				_ = http.NewResponseController(w).Flush()
				time.Sleep(20 * time.Millisecond)
				_, _ = io.WriteString(w, strings.Repeat("x", 100<<10))
			}
			_ = http.NewResponseController(w).Flush() // its length is not known
			_, _ = io.WriteString(w, "bad")
		}, "extension[onfail=block]:example.com;run:guard")
		c.Timeout = time.Minute // with -race it takes long
		// With more handshakes at once a slow computer takes longer to begin
		// one than the proxy waits, and then it is not intercepted.
		c.Transport.(*http.Transport).MaxConnsPerHost = 60
		get := func(path string) (int, string) {
			req, _ := http.NewRequest("GET", "https://example.com"+path, nil)
			return statusOf(t, c, req)
		}
		// With no connection yet, h2 opens many and hangs up all but one, which
		// can look as if the app refuses Snake's certificate.
		if s, _ := get("/"); s != 403 {
			t.Errorf("%s: %d for the first", proto, s)
		}
		var past atomic.Int64
		var all sync.WaitGroup
		for i := range 200 {
			all.Go(func() {
				if s, _ := get([]string{"/", "/slow", "/zip", "/some"}[i%4]); s != 403 {
					past.Add(1)
				}
			})
		}
		for range 48 { // more than the app's connection has room for
			all.Go(func() {
				req, _ := http.NewRequest("POST", "https://example.com/up", strings.NewReader(strings.Repeat("x", 250<<10)+"bad"))
				req.Header.Set("Content-Type", "text/plain")
				if s, b := statusOf(t, c, req); s != 403 || strings.Contains(b, "bad") {
					past.Add(1)
				}
			})
		}
		all.Wait()
		if past.Load()+reached.Load() > 0 {
			t.Errorf("%s: %d got past, %d uploads", proto, past.Load(), reached.Load())
		}
		if _, room := h.Bodies(); room.Take(t.Context(), extension.Phone.Bodies) != nil {
			t.Errorf("%s: room is left taken", proto)
		} else {
			room.Give(extension.Phone.Bodies)
		}
		for range 4 {
			_, _ = get("/999")
			_, _ = get("/header")
		}
		if st := h.State("Guard"); !st.Paused.IsZero() {
			t.Errorf("%s: %+v", proto, st)
		}
	}
}

// One that is not allowed does not change nor delay anything.
func TestExtensionNotAsked(t *testing.T) {
	more := make(chan struct{})
	_, c, _ := extensionRig(t, "h2", guard, false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, r.Header.Get("If-None-Match"))
		_ = http.NewResponseController(w).Flush()
		<-more
	}, "extension:example.com;run:Guard")
	req, _ := http.NewRequest("GET", "https://example.com/", nil)
	req.Header.Set("If-None-Match", `"1"`)
	start := time.Now()
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b := make([]byte, 3)
	if _, err := io.ReadFull(res.Body, b); err != nil || string(b) != `"1"` || time.Since(start) > 2*time.Second {
		t.Errorf("%q %v after %v", b, err, time.Since(start))
	}
	close(more)
}

// What an extension answers itself is not held for the person, one that turns
// GET to HEAD fails, and the next one sees the headers of the new text.
func TestExtensionTurns(t *testing.T) {
	r, c, h := extensionRig(t, "h2", "", true, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=iso-2022-jp")
		w.Header().Set("ETag", `"1"`)
		_, _ = io.WriteString(w, "hello")
	}, "extension:example.com;run:A", "extension:example.com;run:B")
	h.Set([]extension.Source{
		{Name: "A", Allowed: true, Code: `function request(r) { if (r.url.endsWith("/mine")) return reply({ body: "me" }); r.method = "HEAD"; } function answer(a) { a.body += "é"; }`},
		{Name: "B", Allowed: true, Code: `function answer(a) { a.body += a.headers["content-type"] + a.headers.etag; }`},
	})
	r.Hub.SetContent(true)
	if err := r.Hub.Hold([]string{"example.com"}, ""); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://example.com/mine", nil)
	if s, b := statusOf(t, c, req); s != 200 || b != "me" {
		t.Errorf("%d %q", s, b)
	}
	_ = r.Hub.Hold(nil, "")
	req, _ = http.NewRequest("GET", "https://example.com/x", nil)
	if s, b := statusOf(t, c, req); s != 200 || b != "helloétext/plain; charset=utf-8undefined" {
		t.Errorf("%d %q", s, b)
	}
}

// One that only watches changes and blocks nothing, also when it fails.
func TestExtensionLinesWatch(t *testing.T) {
	lines := []string{"extension[onfail=block]:example.com;run:Both", "extension[onfail=block]:example.com/bad;run:Bad"}
	r, c := rulesRig(t, []string{"h2"}, everywhere{Sites: lines}, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "site "+r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("X-New")+r.Header.Get("If-None-Match")+" "+string(b))
	})
	h := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
	t.Cleanup(h.Close)
	h.Set([]extension.Source{
		{Name: "Both", Allowed: true, Watch: true, Code: `
			function request(r) { if (r.url.endsWith("/stop")) return "block"; r.url += "?a"; r.headers["x-new"] = "yes"; r.body += "!"; }
			function answer(a) { return "block"; }`},
		{Name: "Bad", Allowed: true, Watch: true, Code: `function request(r) { null.x; }`},
	})
	r.Extensions = h
	r.Hub.After(0)
	if err := r.Configure(everywhere{On: true, Sites: lines}.with(nil)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/x", "/stop", "/bad", "/bad", "/bad", "/bad"} { // from the third on it rests
		req, _ := http.NewRequest("POST", "https://example.com"+path, strings.NewReader("abc"))
		req.Header.Set("If-None-Match", "tag")
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if want := "site POST " + path + " tag abc"; res.StatusCode != 200 || string(b) != want {
			t.Errorf("%s: %d %q, want %q", path, res.StatusCode, b, want)
		}
	}
	// Those that change an answer need it whole: then this would be missing.
	req, _ := http.NewRequest("GET", "https://example.com/y", nil)
	req.Header.Set("If-None-Match", "tag")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != "site GET /y tag " {
		t.Errorf("%q", b)
	}
	var log []string
	for _, l := range h.Log("both") {
		log = append(log, l.Text)
	}
	if got := strings.Join(log, "\n"); !strings.Contains(got, "would block the answer to POST https://example.com/x") || !strings.Contains(got, "would block the request POST https://example.com/stop") {
		t.Error(got)
	}
}
