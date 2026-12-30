package export

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// A shell gives curl exactly what the request holds, and runs nothing of it.
func TestCurl(t *testing.T) {
	nasty := "a'b\"c$(echo no)`echo no`\\n!x\n\té\u202e 中 %PATH% \x01"
	d := inspect.Draft{Method: "PUT", URL: "https://site.test/a?b=[1]&c='$(id)'", Headers: []string{"content-type: text/plain", "x-odd: " + strings.ReplaceAll(nasty, "\n", ""), "x-none:", "accept-encoding: br"}, Body: nasty}
	want := []string{"--globoff", "--url", d.URL, "-X", "PUT", "-H", "content-type: text/plain", "-H", d.Headers[1], "-H", "x-none;", "--compressed", "--data-raw", nasty}
	for _, sh := range []string{"bash", "zsh"} {
		if _, err := exec.LookPath(sh); err != nil {
			continue
		}
		out, err := exec.Command(sh, "-c", `curl() { printf '%s\0' "$@"; }; `+Curl(d, false)).Output()
		if err != nil {
			t.Fatal(sh, err)
		}
		if got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00"); strings.Join(got, "\x00") != strings.Join(want, "\x00") {
			t.Fatalf("%s: %q", sh, got)
		}
	}
	// A plain sh (here: dash) runs nothing of it either.
	dir := t.TempDir()
	for _, v := range []string{"'; touch x; #", "'\n; touch x; #", "\\'; touch x; #\t", "!'; touch x; '"} {
		c := exec.Command("sh", "-c", "curl() { :; }; "+Curl(inspect.Draft{Method: "GET", URL: "https://site.test/" + v, Body: v}, false))
		c.Dir = dir
		_ = c.Run()
		if f, _ := os.ReadDir(dir); len(f) > 0 {
			t.Fatalf("%q was run", v)
		}
	}
	// fish takes \' within '…' for a quote: then $'…' stops it.
	if s := posix(`\'; touch x; #'`); !strings.HasPrefix(s, "$'") {
		t.Fatal(s)
	}
	if s := Curl(inspect.Draft{Method: "GET", URL: "https://site.test/", Headers: []string{`a: x\`, "b: ; touch x; #"}}, false); strings.Contains(s, `x\' `) || !strings.Contains(s, `$'a: x\\'`) {
		t.Fatal(s)
	}
	if s := Curl(inspect.Draft{Method: "GET", URL: "https://site.test/"}, false); s != "curl --globoff --url 'https://site.test/'" {
		t.Fatal(s)
	}
	if s := Curl(inspect.Draft{Method: "POST", URL: "https://site.test/", Body: "a"}, false); strings.Contains(s, "-X") || !strings.Contains(s, "'content-type:'") {
		t.Fatal(s)
	}
	if s := Curl(inspect.Draft{Method: "POST", URL: "https://site.test/"}, false); !strings.Contains(s, "-X 'POST'") {
		t.Fatal(s)
	}
}

func TestCurlWindows(t *testing.T) {
	for in, want := range map[string]string{
		`a" & calc & "`: `^"a^"^" ^& calc ^& ^"^"^"`,
		`%PATH%`:        `^"^%^PATH^%^"`,
		"a\nb":          "^\"a^\n\nb^\"",
		`c:\x`:          `^"c:^\^\x^"`,
		"é":             `^"^ ^"`,
	} {
		if got := windows(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if !CurlLoses(inspect.Draft{Body: "é"}, true) || CurlLoses(inspect.Draft{Body: "é\n"}, false) || CurlLoses(inspect.Draft{Body: "a\nb"}, true) || !CurlLoses(inspect.Draft{Body: "a\x00"}, false) {
		t.Error("loses")
	}
}

func TestHAR(t *testing.T) {
	e := inspect.Event{ID: 1, Conn: 7, Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Host: "site.test", Path: "/cb?code=SECRET1&q=a+b&access_token=SECRET2", Proto: "h2",
		Method: "POST", Status: 302, HasContent: true, Done: true, Millis: 12, Sent: 3, Recv: 4,
		ReqHeaders: []string{"content-type: text/plain", "cookie: sid=SECRET3; a=b", "authorization: Bearer SECRET4", "x-api-key: SECRET5", "referer: https://x.test/?token=SECRET6&z=1", "accept: */*"},
		ReqBody:    "one", RespHeaders: []string{"set-cookie: sid=SECRET7; Path=/", "location: https://y.test/#id_token=SECRET8"}, RespImage: []byte("\x89PNG")}
	write := func(logins bool, e ...inspect.Event) (string, error) {
		var b strings.Builder
		err := HAR(&b, func(yield func(*inspect.Event) bool) {
			for i := range e {
				if !yield(&e[i]) {
					return
				}
			}
		}, "1.0", logins)
		if !json.Valid([]byte(b.String())) {
			t.Fatal(b.String())
		}
		return b.String(), err
	}
	clean, err := write(false, e)
	if err != nil || strings.Contains(string(clean), "SECRET") || !strings.Contains(string(clean), "accept") {
		t.Fatalf("%v %s", err, clean)
	}
	all, _ := write(true, e, e)
	for _, n := range "12345678" {
		if !strings.Contains(string(all), "SECRET"+string(n)) {
			t.Fatalf("SECRET%c is missing: %s", n, all)
		}
	}
	for _, p := range []string{"/a;jsessionid=SECRET", "/a?next=https%3A%2F%2Fy%2F%3Ftoken%3DSECRET%26z%3D1", "/a?next=https://y/?token=SECRET", "/a?oobCode=SECRET", "/a?SAMLResponse=SECRET",
		"/a?x=eyJSECRET.eyJSECRET.SECRET", "/a?u=https%3A%2F%2Fme%3ASECRET%40y%2F", "/a?%74oken=SECRET", "/a?a=b%253Fsid%253DSECRET", "/a?token=x,SECRET", "/a?token=x;SECRET'SECRET", "/a?u=https%3A%2F%2Fy%2F%3Ftoken%3Dx%2CSECRET",
		"/a?data=%7B%22token%22%3A%22SECRET%22%7D", "/a;b=1;jsessionid=SECRET", "/a?d=%7B%22token%22%3A%5B%22SECRET%22%5D%7D"} {
		e := inspect.Event{Host: "s.test", Path: p, ReqHeaders: []string{"x-back: https://s.test" + p}, RespHeaders: []string{"location: /x#/cb?code=SECRET", "refresh: 0; url=" + p, "link: <" + p + ">; rel=next",
			"cf-access-jwt-assertion: SECRET", "ocp-apim-subscription-key: SECRET", "x-cookie: SECRET", "x-odd: Bearer SECRET", `x-a: token="SECRET SECRET"`, "content-type: text/html; token=SECRET"}}
		if s, _ := write(false, e); strings.Contains(s, "SECRET") {
			t.Errorf("%s: %s", p, s)
		}
	}
	if s := scrub("/a?q=a+b&n=%2F&u=https%3A%2F%2Fy%2F%3Fa%3D1", 0, inAddress); s != "/a?q=a+b&n=%2F&u=https%3A%2F%2Fy%2F%3Fa%3D1" {
		t.Error("changed without a login:", s)
	}
	var h struct {
		Log struct {
			harLog
			Entries []harEntry `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal([]byte(all), &h); err != nil || len(h.Log.Entries) != 2 {
		t.Fatal(err)
	}
	g := h.Log.Entries[0]
	if h.Log.Version != "1.2" || g.Started != "2026-01-02T03:04:05.000Z" || g.Time != 12 || g.Request.HTTPVersion != "HTTP/2" || g.Request.PostData.Text != "one" ||
		len(g.Request.QueryString) != 3 || g.Request.QueryString[1] != (harPair{"q", "a b"}) || len(g.Request.Cookies) != 2 || g.Response.Cookies[0] != (harPair{"sid", "SECRET7"}) ||
		g.Response.Content.Encoding != "base64" || g.Response.Content.Text != "iVBORw==" && g.Response.Content.Text != "iVBORw" || !strings.HasPrefix(g.Response.RedirectURL, "https://y.test") {
		t.Fatalf("%+v", g)
	}
}

func TestHARProtobuf(t *testing.T) {
	e := inspect.Event{Host: "site.test", Path: "/", HasContent: true, Done: true, Recv: 2, RespHeaders: []string{"content-type: application/protobuf"}, RespData: []byte("\x08\x01")}
	var b strings.Builder
	if err := HAR(&b, func(yield func(*inspect.Event) bool) { yield(&e) }, "1.0", false); err != nil || !strings.Contains(b.String(), `"text":"CAE=","encoding":"base64"`) {
		t.Fatalf("%v %s", err, b.String())
	}
}

func TestCurlProtobuf(t *testing.T) {
	d := inspect.Draft{Method: "POST", URL: "https://a.example/", Body: "1: 5\n", BodyFormat: inspect.BodyProtobuf}
	if c := Curl(d, false); strings.Contains(c, "1: 5") || !strings.Contains(c, "-X 'POST'") || !CurlLoses(d, false) {
		t.Fatal(c)
	}
}
