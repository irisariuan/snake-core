package export

import (
	"encoding/json"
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
	if !CurlLoses(inspect.Draft{Body: "é"}) || CurlLoses(inspect.Draft{Body: "a\nb"}) {
		t.Error("loses")
	}
}

func TestHAR(t *testing.T) {
	e := inspect.Event{ID: 1, Conn: 7, Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Host: "site.test", Path: "/cb?code=SECRET1&q=a+b&access_token=SECRET2", Proto: "h2",
		Method: "POST", Status: 302, HasContent: true, Done: true, Millis: 12, Sent: 3, Recv: 4,
		ReqHeaders: []string{"content-type: text/plain", "cookie: sid=SECRET3; a=b", "authorization: Bearer SECRET4", "x-api-key: SECRET5", "referer: https://x.test/?token=SECRET6&z=1", "accept: */*"},
		ReqBody:    "one", RespHeaders: []string{"set-cookie: sid=SECRET7; Path=/", "location: https://y.test/#id_token=SECRET8"}, RespImage: []byte("\x89PNG")}
	clean, err := HAR([]inspect.Event{e}, "1.0", false)
	if err != nil || strings.Contains(string(clean), "SECRET") || !strings.Contains(string(clean), "accept") {
		t.Fatalf("%v %s", err, clean)
	}
	all, _ := HAR([]inspect.Event{e}, "1.0", true)
	for _, n := range "12345678" {
		if !strings.Contains(string(all), "SECRET"+string(n)) {
			t.Fatalf("SECRET%c is missing: %s", n, all)
		}
	}
	var h har
	if err := json.Unmarshal(all, &h); err != nil {
		t.Fatal(err)
	}
	g := h.Log.Entries[0]
	if h.Log.Version != "1.2" || g.Started != "2026-01-02T03:04:05.000Z" || g.Time != 12 || g.Request.HTTPVersion != "HTTP/2" || g.Request.PostData.Text != "one" ||
		len(g.Request.QueryString) != 3 || g.Request.QueryString[1] != (harPair{"q", "a b"}) || len(g.Request.Cookies) != 2 || g.Response.Cookies[0] != (harPair{"sid", "SECRET7"}) ||
		g.Response.Content.Encoding != "base64" || g.Response.Content.Text != "iVBORw==" && g.Response.Content.Text != "iVBORw" || !strings.HasPrefix(g.Response.RedirectURL, "https://y.test") {
		t.Fatalf("%+v", g)
	}
}
