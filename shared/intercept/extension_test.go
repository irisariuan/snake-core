package intercept

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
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
		r, c := rulesRig(t, []string{proto}, config.MITM{SiteRules: lines}, site)
		h := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
		t.Cleanup(h.Close)
		var all []extension.Source
		for n, code := range code {
			all = append(all, extension.Source{Name: n, Code: code, Allowed: true})
		}
		h.Set(all)
		r.Extensions = h
		r.Hub.After(0)
		if err := r.Configure(config.MITM{On: true, SiteRules: lines}, nil); err != nil {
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
