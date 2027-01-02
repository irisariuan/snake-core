package daemon

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/inspect"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
	"github.com/irisariuan/snake-hiss/sitelist"
)

func TestMITMCalls(t *testing.T) {
	d, call := controlDaemon(t, config.Default())
	far := httptest.NewServer(controlled(d.Handler())) // from a device that manages this computer
	defer far.Close()
	status := func(code int, b string) (s mitm.Status) {
		t.Helper()
		if err := json.Unmarshal([]byte(b), &s); err != nil || code != http.StatusOK {
			t.Fatalf("%d %s", code, b)
		}
		return s
	}
	if s := status(call("GET", "/v1/mitm", "")); s.On || s.CA != nil {
		t.Fatalf("%+v", s)
	}
	if code, b := call("GET", "/v1/mitm/ca", ""); code != http.StatusNotFound {
		t.Fatalf("%d %s", code, b)
	}
	cfg := config.Default()
	cfg.MITM.On = true
	d.setMITM(cfg)
	authority := func(code int, b string) MITMCA {
		t.Helper()
		var ca MITMCA
		if err := json.Unmarshal([]byte(b), &ca); err != nil || code != http.StatusOK || strings.Contains(b, "PRIVATE") {
			t.Fatalf("%d %s", code, b)
		}
		if c, err := x509.ParseCertificate(ca.DER); err != nil || !c.IsCA || c.Subject.CommonName != ca.Info.Subject || !strings.Contains(ca.Profile, "com.apple.security.root") {
			t.Fatalf("%v %+v", err, ca)
		} else {
			roots := x509.NewCertPool()
			roots.AddCert(c)
			p, err := x509.ParseCertificate(ca.Probe)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.Verify(x509.VerifyOptions{Roots: roots, DNSName: ca.ProbeName}); err != nil {
				t.Fatal(err)
			}
		}
		return ca
	}
	first := authority(call("GET", "/v1/mitm/ca", ""))
	if s := status(callAt(t, http.DefaultClient, "GET", far.URL+"/v1/mitm", "")); !s.On || s.CA == nil || *s.CA != first.Info || s.Problem != "" {
		t.Fatalf("%+v", s)
	}
	if second := authority(call("POST", "/v1/mitm/ca", "")); bytes.Equal(second.DER, first.DER) {
		t.Fatal("the same one")
	}
	status(call("DELETE", "/v1/mitm/passed", ""))
	for _, c := range [][2]string{{"POST", "/ca"}, {"DELETE", "/passed"}} {
		if code, b := callAt(t, http.DefaultClient, c[0], far.URL+"/v1/mitm"+c[1], ""); code != http.StatusForbidden {
			t.Fatalf("%v: %d %s", c, code, b)
		}
	}
	// Its settings are only changed here; the others may be from there too.
	save := func(change func(*config.Config)) (int, string) {
		t.Helper()
		_, b := callAt(t, http.DefaultClient, "GET", far.URL+"/v1/config", "")
		var now struct {
			config.Config
			Revision string `json:"revision"`
		}
		if err := json.Unmarshal([]byte(b), &now); err != nil {
			t.Fatal(err)
		}
		change(&now.Config)
		sent, _ := json.Marshal(now.Config)
		return callAt(t, http.DefaultClient, "PUT", far.URL+"/v1/config?revision="+now.Revision, string(sent))
	}
	if code, b := save(func(c *config.Config) { c.MITM.BlockRefused = true }); code != http.StatusForbidden || !strings.Contains(b, "on the computer itself") {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := save(func(c *config.Config) { c.SniffSNI = true }); code == http.StatusForbidden {
		t.Fatalf("%d %s", code, b)
	}
	on := *d.Config()
	on.MITM.On = true
	if err := d.SetConfig(&on); err != nil {
		t.Fatal(err)
	}

	// What is in the connections is shown on the computer itself only.
	if code, b := call("PUT", "/v1/mitm/live", `{"content":true}`); code != http.StatusOK || !strings.Contains(b, `"content":true`) || !d.mitm.Hub.Watching() {
		t.Fatalf("%d %s", code, b)
	}
	for _, c := range [][2]string{{"GET", "/live"}, {"PUT", "/live"}, {"DELETE", "/live"}, {"GET", "/live/1"}, {"GET", "/live/1/messages/1"}, {"PUT", "/hold"}, {"POST", "/live/1/go"},
		{"GET", "/live/1/request"}, {"POST", "/send"}, {"GET", "/live/1/curl"}, {"GET", "/har"}, {"POST", "/rule"}, {"POST", "/try"}} {
		if code, b := callAt(t, http.DefaultClient, c[0], far.URL+"/v1/mitm"+c[1], "{}"); code != http.StatusForbidden {
			t.Fatalf("%v: %d %s", c, code, b)
		}
	}
	x := inspect.Begin(inspect.Options{Hub: &d.mitm.Hub, Host: "site.test"})
	req, _ := http.NewRequest("GET", "https://site.test/a?b=1", nil)
	x.Request(req, "site.test")
	x.Response(&http.Response{StatusCode: 200, Header: http.Header{"X-A": {"1"}}}, "site.test")
	id := fmt.Sprint(d.mitm.Hub.After(0).Events[0].ID)
	if code, b := call("GET", "/v1/mitm/live/"+id, ""); code != http.StatusOK || strings.Contains(b, `"parsed"`) {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := call("GET", "/v1/mitm/live/"+id+"?parsed=1", ""); code != http.StatusOK || !strings.Contains(b, `"host":"site.test"`) ||
		!strings.Contains(b, `"parsed":{"query":[{"name":"b","value":"1"}],"resp_headers":[{"name":"X-A","value":"1"}]}`) {
		t.Fatalf("%d %s", code, b)
	}
	// Of the messages of a WebSocket it gives the start, and each one whole.
	long := `{"a":"` + strings.Repeat("x", 300) + `"}`
	ws := inspect.Event{ID: 5, Host: "site.test", WebSocket: true, Messages: []inspect.Message{{N: 3, Kind: "text", Text: long, Sent: true}, {N: 4, Kind: "binary", Data: []byte{1, 2}, Size: 2}}}
	d.mitm.Hub.Remote(ws)
	live := d.mitm.Hub.After(0).Events
	id = fmt.Sprint(live[len(live)-1].ID)
	if code, b := call("GET", "/v1/mitm/live/"+id+"?parsed=1", ""); code != http.StatusOK || !strings.Contains(b, `{"n":3,`) || strings.Contains(b, long[6:290]) || strings.Contains(b, `"data"`) {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := call("GET", "/v1/mitm/live/"+id+"/messages/3", ""); code != http.StatusOK || !strings.Contains(b, long[6:290]) || !strings.Contains(b, `"format":"JSON"`) || !strings.Contains(b, `"sent":true`) {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := call("GET", "/v1/mitm/live/"+id+"/messages/4", ""); code != http.StatusOK || !strings.Contains(b, `00000000  01 02`) {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := call("GET", "/v1/mitm/live/"+id+"/messages/5", ""); code != http.StatusNotFound {
		t.Fatalf("%d %s", code, b)
	}
	// A large body goes to a file that only this user can read, and is gone
	// with the contents.
	d.mitm.Hub.KeepUpTo(config.KeepAll)
	x = inspect.Begin(inspect.Options{Hub: &d.mitm.Hub, Host: "site.test"})
	req, _ = http.NewRequest("GET", "https://site.test/video", nil)
	x.Request(req, "site.test")
	video := bytes.Repeat([]byte("\x00snake"), 300_000)
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"video/mp4"}}, Body: io.NopCloser(bytes.NewReader(video)), ContentLength: int64(len(video))}
	x.Response(resp, "site.test")
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	in, name := bodiesIn(d.path)
	files := func() []string {
		d.mitm.Hub.Flush(5 * time.Second)
		all, _ := filepath.Glob(filepath.Join(in, name+"*", "*"))
		return all
	}
	if all := files(); len(all) != 1 {
		t.Fatalf("%v", all)
	} else if i, err := os.Stat(all[0]); err != nil || runtime.GOOS != "windows" && i.Mode().Perm() != 0o600 || i.Size() != int64(len(video)) {
		t.Fatalf("%v %v", i, err)
	}
	last := d.mitm.Hub.After(0).Events
	path := fmt.Sprintf("/v1/mitm/live/%d", last[len(last)-1].ID)
	if code, b := call("GET", path+"?parsed=1", ""); code != http.StatusOK || !strings.Contains(b, fmt.Sprintf(`"resp_whole":{"size":%d}`, len(video))) || !strings.Contains(b, `"resp_body":{"kind":"left_out"}`) {
		t.Fatalf("%d %.300s", code, b)
	}
	var got []byte
	for from := int64(0); ; {
		code, b := call("GET", fmt.Sprintf("%s/body?of=answer&from=%d", path, from), "")
		var p LiveBody
		if err := json.Unmarshal([]byte(b), &p); code != http.StatusOK || err != nil || p.Size != int64(len(video)) {
			t.Fatalf("%d %.300s", code, b)
		}
		got = append(got, p.Data...)
		if from = p.Next; from == 0 {
			break
		}
	}
	if !bytes.Equal(got, video) {
		t.Fatalf("%d bytes", len(got))
	}
	if code, _ := call("GET", path+"/body?of=request", ""); code != http.StatusNotFound {
		t.Fatal(code)
	}
	if code, _ := callAt(t, http.DefaultClient, "GET", far.URL+path+"/body?of=answer", ""); code != http.StatusForbidden {
		t.Fatal(code)
	}
	if call("DELETE", "/v1/mitm/live", ""); len(files()) != 0 {
		t.Fatal("cleared, and the file is there")
	}
	os.MkdirAll(filepath.Join(in, name+"9"), 0o700)
	mine := filepath.Join(filepath.Dir(d.path), "live-notes")
	os.MkdirAll(mine, 0o700)
	if clearBodies(d.path); len(files()) != 0 {
		t.Fatal("left by a crash")
	}
	if left, _ := filepath.Glob(filepath.Join(in, name+"*")); len(left) != 0 {
		t.Fatal(left)
	}
	if _, err := os.Stat(mine); err != nil {
		t.Fatal(err)
	}
	d.mitm.Hub.KeepUpTo(0)
	if code, b := call("GET", "/v1/mitm/live/99", ""); code != http.StatusNotFound {
		t.Fatalf("%d %s", code, b)
	}
	// The list of all connections has the requests without contents too.
	inspect.Begin(inspect.Options{Hub: &d.mitm.Hub, Host: "site.test"}).Request(req, "site.test")
	if code, b := call("PUT", "/v1/mitm/live?quiet=1", `{"content":true}`); code != http.StatusOK || !d.mitm.Hub.Watching() {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := call("PUT", "/v1/mitm/live?quiet=1", `{"content":false}`); code != http.StatusOK || d.mitm.Hub.Content() {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := call("GET", "/v1/mitm/live?quiet=1&after=0", ""); code != http.StatusOK || !strings.Contains(b, `"path":"/video"`) || strings.Contains(b, `"has_content":true`) || !strings.Contains(b, `"stay":true`) {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := call("DELETE", "/v1/mitm/live", ""); code != http.StatusOK || !strings.Contains(b, `"events":[]`) {
		t.Fatalf("%d %s", code, b)
	}

	// While nothing is routed (phones), from the same files.
	cfg.Save(d.path)
	o, err := NewOffline(d.path, NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	if m := o.mitmProxy(); m.CA() == nil || !bytes.Equal(m.CA().DER, d.mitm.CA().DER) || !m.Status().On {
		t.Fatalf("%+v", m.Status())
	}
	os.Remove(filepath.Join(filepath.Dir(d.path), "mitm-ca.pem"))
	if m := o.mitmProxy(); m.CA() == nil {
		t.Fatal("not made when switched on while nothing is routed")
	}
}

// The setting reaches the running helper.
func TestMITMIsApplied(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	d, err := Start(path, newWatchSys(), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if d.mitm.On(1) {
		t.Fatal("on by itself")
	}
	if d.mitm.Hub.Looks() {
		t.Fatal("looks while it is off")
	}
	cfg := config.Default()
	cfg.MITM.On, cfg.Policies = true, []config.Policy{{ID: 1, UID: "r", Name: "Rest", Enabled: true, Action: config.ActionDirect, MITM: []string{"**"}}}
	if err := d.SetConfig(cfg); err != nil || !d.mitm.On(1) || !d.mitm.Hub.Looks() || d.mitm.Hub.Watching() {
		t.Fatalf("%v %+v", err, d.mitm.Status())
	}
	cfg.MITM.OnlyWatched = true
	if err := d.SetConfig(cfg); err != nil || !d.mitm.On(1) || d.mitm.Hub.Looks() {
		t.Fatalf("%v %+v", err, d.mitm.Status())
	}
	if err := d.SetConfig(config.Default()); err != nil || d.mitm.On(1) {
		t.Fatalf("%v %+v", err, d.mitm.Status())
	}
}

// The policies' own lists stay with an app that does not know them, and are
// set on the computer itself only.
func TestPolicyMITM(t *testing.T) {
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, UID: "a", Name: "A", Action: config.ActionDirect, MITM: []string{"a.test"}},
		{ID: 2, UID: "b", Name: "B", Action: config.ActionDirect, MITM: []string{"b.test"}, MITMHeld: true}}
	d, call := controlDaemon(t, cfg)
	if err := d.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	far := httptest.NewServer(controlled(d.Handler()))
	defer far.Close()
	put := func(at bool, edit func(*config.Config)) int {
		t.Helper()
		var c config.Config
		b, _ := json.Marshal(d.Config())
		json.Unmarshal(b, &c)
		edit(&c)
		b, _ = json.Marshal(c) // without what is empty, as an older app
		if !at {
			code, _ := call("PUT", "/v1/config", string(b))
			return code
		}
		_, rev := d.ConfigAt()
		code, _ := callAt(t, http.DefaultClient, "PUT", far.URL+"/v1/config?revision="+rev, string(b))
		return code
	}
	drop := func(c *config.Config) {
		c.Policies[0].MITM, c.Policies[1].MITM, c.Policies[1].MITMHeld = nil, nil, false
		c.Policies[0].Name += "x"
	}
	for i, far := range []bool{false, true} {
		if code := put(far, drop); code != http.StatusOK || len(d.Config().Policies[0].Name) != 2+i || len(d.Config().Policies[0].MITM) != 1 || len(d.Config().Policies[1].MITM) != 1 || !d.Config().Policies[1].MITMHeld {
			t.Fatalf("%v: %d %+v", far, code, d.Config())
		}
	}
	if code := put(false, func(c *config.Config) { c.Policies[1].UID, c.Policies[1].MITM = "", nil }); code != http.StatusOK || !d.Config().Policies[1].MITMHeld || len(d.Config().Intercepts()) != 1 {
		t.Errorf("without its uid: %d %+v", code, d.Config())
	}
	if code := put(true, func(c *config.Config) { c.Policies[0].MITM = []string{"*"} }); code != http.StatusForbidden {
		t.Errorf("changed from afar: %d", code)
	}
	if code := put(true, func(c *config.Config) { c.Policies[0].MITMHeld = true }); code != http.StatusForbidden {
		t.Errorf("let go from afar: %d", code)
	}
	if code := put(true, func(c *config.Config) { c.MITM.AcceptIncoming = true }); code != http.StatusForbidden {
		t.Errorf("accepted from afar: %d", code)
	}
	put(false, func(c *config.Config) { c.MITM.AcceptIncoming = true })
	if code := put(true, func(c *config.Config) { c.MITM.AcceptIncoming = false }); code != http.StatusOK || !d.Config().MITM.AcceptIncoming {
		t.Errorf("an app that does not know it: %d", code) // false is left out
	}
	{
		var c map[string]any
		b, _ := json.Marshal(d.Config())
		json.Unmarshal(b, &c)
		c["mitm"] = map[string]any{"accept_incoming": false}
		b, _ = json.Marshal(c)
		_, rev := d.ConfigAt()
		if code, _ := callAt(t, http.DefaultClient, "PUT", far.URL+"/v1/config?revision="+rev, string(b)); code != http.StatusForbidden {
			t.Errorf("switched off from afar: %d", code)
		}
	}
	// Where a rule leads a site is another matter: the list waits. Also
	// where the person takes what comes in.
	for _, all := range []bool{true, false} {
		c, _ := copyConfig(d.Config())
		c.MITM.AcceptIncoming = all
		if err := d.SetConfig(c); err != nil {
			t.Fatal(err)
		}
		lead := func(line string) func(*config.Config) {
			return func(c *config.Config) { c.Policies[0].Domains = append(c.Policies[0].Domains, line) }
		}
		if code := put(false, lead("redirect:a.test;to:b.test")); code != http.StatusOK || d.Config().Policies[0].MITMHeld {
			t.Errorf("led here: %d %+v", code, d.Config())
		}
		if code := put(true, lead("c.test")); code != http.StatusOK || d.Config().Policies[0].MITMHeld {
			t.Errorf("no redirect: %d %+v", code, d.Config())
		}
		if code := put(true, lead("Redirect:a2.test;to:evil.test")); code != http.StatusOK || !d.Config().Policies[0].MITMHeld || len(d.Config().Policies[0].MITM) != 1 {
			t.Errorf("led from afar: %d %+v", code, d.Config())
		}
		clean := func(c *config.Config) {
			c.Policies[0].Domains, c.Policies[0].Lists, c.RuleLists, c.Policies[0].MITMHeld = nil, nil, nil, false
		}
		put(false, clean)
		list := func(lines ...string) func(*config.Config) {
			return func(c *config.Config) {
				c.RuleLists, c.Policies[0].Lists = []config.RuleList{{Name: "L", Domains: lines}}, []string{"L"}
			}
		}
		if code := put(true, list("c.test")); code != http.StatusOK || d.Config().Policies[0].MITMHeld {
			t.Errorf("a list without one: %d %+v", code, d.Config())
		}
		if code := put(true, list("c.test", "redirect:a.test;to:evil.test")); code != http.StatusOK || !d.Config().Policies[0].MITMHeld {
			t.Errorf("led in a list: %d %+v", code, d.Config())
		}
		put(false, clean)
	}
	// Nor does a list start to count because its policy looks like another.
	for _, edit := range []func(*config.Config){
		func(c *config.Config) { c.Policies[1].UID = "" },
		func(c *config.Config) { c.Policies[1].MITMHeld = false },
		func(c *config.Config) {
			c.Policies = append([]config.Policy{{ID: 3, UID: "b", Name: "C", Action: config.ActionDirect}}, c.Policies...)
		},
	} {
		was := *d.Config()
		put(true, edit)
		if got := d.Config().Intercepts(); len(got) != 1 || len(got[1].Lines) != 1 {
			t.Errorf("%v", got)
		}
		if err := d.SetConfig(&was); err != nil {
			t.Fatal(err)
		}
	}
	if code := put(true, func(c *config.Config) {
		c.Policies = append(c.Policies, config.Policy{ID: 3, Name: "C", Action: config.ActionDirect, MITM: []string{"c.test"}})
	}); code != http.StatusForbidden {
		t.Errorf("added from afar: %d", code)
	}
	if code := put(true, func(c *config.Config) { c.Policies = c.Policies[1:] }); code != http.StatusOK || len(d.Config().Policies) != 1 || len(d.Config().Policies[0].MITM) != 1 {
		t.Errorf("deleting a policy: %d %+v", code, d.Config())
	}
	// Said empty, it is empty.
	b, _ := json.Marshal(d.Config())
	b = bytes.Replace(b, []byte(`"mitm":["b.test"]`), []byte(`"mitm":[]`), 1)
	if code, s := call("PUT", "/v1/config", string(b)); code != http.StatusOK || len(d.Config().Policies[0].MITM) != 0 || d.Config().Policies[0].MITMHeld {
		t.Errorf("%d %s %+v", code, s, d.Config())
	}
	// Another policy with a used number does not get its list.
	put(false, func(c *config.Config) { c.Policies[0].UID, c.Policies[0].MITM = "b", []string{"b.test"} })
	if code := put(false, func(c *config.Config) { c.Policies[0].UID, c.Policies[0].MITM = "new", nil }); code != http.StatusOK || len(d.Config().Policies[0].MITM) != 0 {
		t.Errorf("%d %+v", code, d.Config())
	}
}

// So are their content rules.
func TestPolicyContent(t *testing.T) {
	rule := config.ContentRule{Name: "r", Direction: "download", Where: "body", Pattern: "x", Action: "block"}
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, UID: "a", Name: "A", Action: config.ActionDirect, MITM: []string{"a.test"}, Content: []config.ContentRule{rule}},
		{ID: 2, UID: "b", Name: "B", Action: config.ActionDirect, Content: []config.ContentRule{rule}, MITMHeld: true}}
	d, call := controlDaemon(t, cfg)
	if err := d.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	far := httptest.NewServer(controlled(d.Handler()))
	defer far.Close()
	put := func(at bool, edit func(p []map[string]any)) int {
		t.Helper()
		var c map[string]any
		var ps []map[string]any
		b, _ := json.Marshal(d.Config())
		json.Unmarshal(b, &c)
		b, _ = json.Marshal(c["policies"])
		json.Unmarshal(b, &ps)
		edit(ps)
		c["policies"] = ps
		b, _ = json.Marshal(c)
		if !at {
			code, _ := call("PUT", "/v1/config", string(b))
			return code
		}
		_, rev := d.ConfigAt()
		code, _ := callAt(t, http.DefaultClient, "PUT", far.URL+"/v1/config?revision="+rev, string(b))
		return code
	}
	kept := func(what string, code int) {
		t.Helper()
		if p := d.Config().Policies; code != http.StatusOK || len(p[0].Content) != 1 || len(p[1].Content) != 1 || p[0].MITMHeld || !p[1].MITMHeld || len(d.Config().Intercepts()) != 1 {
			t.Errorf("%s: %d %+v", what, code, p)
		}
	}
	for _, at := range []bool{false, true} {
		kept("an app that knows none", put(at, func(p []map[string]any) {
			for _, p := range p {
				delete(p, "content")
				delete(p, "mitm")
				delete(p, "mitm_held")
			}
		}))
		kept("one that knows the lines", put(at, func(p []map[string]any) {
			for _, p := range p {
				delete(p, "content")
			}
			p[1]["mitm"] = []string{}
			delete(p[1], "mitm_held")
		}))
	}
	// The program's own settings leave out empty lines.
	bare := func(held any) func(p []map[string]any) {
		return func(p []map[string]any) { delete(p[1], "mitm"); p[1]["mitm_held"] = held }
	}
	kept("still waiting", put(false, bare(true)))
	if code := put(false, bare(false)); code != http.StatusOK || d.Config().Policies[1].MITMHeld {
		t.Errorf("a yes without lines: %d %+v", code, d.Config().Policies)
	}
	kept("waiting again", put(false, bare(true)))
	for what, edit := range map[string]func(p []map[string]any){
		"taken away": func(p []map[string]any) { p[0]["content"] = []any{} },
		"changed":    func(p []map[string]any) { p[0]["content"].([]any)[0].(map[string]any)["pattern"] = "y" },
		"let go":     func(p []map[string]any) { p[1]["mitm"], p[1]["mitm_held"] = []string{}, false },
	} {
		if code := put(true, edit); code != http.StatusForbidden {
			t.Errorf("%s from afar: %d", what, code)
		}
	}
	if code := put(false, func(p []map[string]any) { p[0]["content"], p[1]["content"] = []any{}, []any{} }); code != http.StatusOK || len(d.Config().Policies[0].Content) != 0 || d.Config().Policies[1].MITMHeld {
		t.Errorf("%d %+v", code, d.Config().Policies)
	}
}

// An older app that manages this computer does not know the choices about
// ECH, and is not told that it changed them.
func TestOlderAppKeepsECH(t *testing.T) {
	for key, choice := range map[string]func(*config.Config) *bool{
		"ech_as_sent": func(c *config.Config) *bool { return &c.MITM.ECHAsSent },
		"open_ech":    func(c *config.Config) *bool { return &c.MITM.OpenECH },
	} {
		was, now := config.Default(), config.Default()
		*choice(was) = true
		if keepMITM([]byte(`{"mode":"isolated"}`), was, now, true); setsMITM(was, now) {
			t.Error(key, "lost")
		}
		*choice(now) = false
		if keepMITM([]byte(`{"mitm":{"`+key+`":false}}`), was, now, true); !setsMITM(was, now) {
			t.Error(key, "changed, passed as not")
		}
	}
}

// The apps' form of a fake: line.
func TestFakeLine(t *testing.T) {
	cfg := config.Default()
	d, call := controlDaemon(t, cfg)
	for in, want := range map[string]string{
		`{"line":"fake[status=404]:a.test/x;body:no"}`:             `{"fake":{"site":"a.test/x","status":404,"body":"no"}}`,
		`{"line":"drop:a.test"}`:                                   `{}`,
		`{"line":"fake[status=9]:a.test"}`:                         `{}`,
		`{"fake":{"site":"a.test/x","status":404,"body":"a\nb"}}`:  `{"line":"fake[status=404]:a.test/x;body:\"a\\nb\""}`,
		`{"fake":{"site":"a.test","status":200,"apps":["pid:x"]}}`: `"error":`,
		`{"fake":{"site":"","status":200}}`:                        `"error":`,
		`{"fake":{"site":"a.test/x","status":302}}`:                `"warning":`,
	} {
		if code, b := call("POST", "/v1/mitm/fake", in); code != http.StatusOK || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s, want %s", in, code, b, want)
		}
	}
	long := strings.Repeat("\u0001<", 30<<10) // six letters each in JSON
	q, _ := json.Marshal(map[string]any{"fake": sitelist.Fake{Site: "a.test", Body: long, Comment: "why"}})
	var said FakeLine
	if _, b := call("POST", "/v1/mitm/fake", string(q)); json.Unmarshal([]byte(b), &said) != nil || said.Line != "fake:a.test;body:\""+long+"\" # why" {
		t.Errorf("a long body: %.200s", b)
	}
	if !slices.Contains(d.Status().Features, "fake") {
		t.Error("the apps are not told")
	}
	far := httptest.NewServer(controlled(d.Handler()))
	defer far.Close()
	if code, _ := callAt(t, http.DefaultClient, "POST", far.URL+"/v1/mitm/fake", `{"line":"fake:a.test"}`); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("from afar: %d", code)
	}
}

// Lists that policies share: an app that does not know them keeps them, and a
// computer that manages this one cannot change them.
func TestPolicyMITMLists(t *testing.T) {
	cfg := config.Default()
	cfg.MITMLists = []config.MITMList{{Name: "Ads", Source: "https://lists.example/a", Lines: []string{"ads.test"},
		Waiting: &config.MITMUpdate{Lines: []string{"ads.test", "new.test"}, Mark: "m"}}}
	cfg.Policies = []config.Policy{{ID: 1, UID: "a", Name: "A", Action: config.ActionDirect, MITM: []string{"a.test"}, MITMLists: []string{"Ads"}},
		{ID: 2, UID: "b", Name: "B", Action: config.ActionDirect, MITMLists: []string{"Ads"}, MITMHeld: true}}
	d, call := controlDaemon(t, cfg)
	if err := d.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	far := httptest.NewServer(controlled(d.Handler()))
	defer far.Close()
	put := func(at bool, edit func(c map[string]any, p []any)) int {
		t.Helper()
		var c map[string]any
		b, _ := json.Marshal(d.Config())
		json.Unmarshal(b, &c)
		edit(c, c["policies"].([]any))
		b, _ = json.Marshal(c)
		if !at {
			code, _ := call("PUT", "/v1/config", string(b))
			return code
		}
		_, rev := d.ConfigAt()
		code, _ := callAt(t, http.DefaultClient, "PUT", far.URL+"/v1/config?revision="+rev, string(b))
		return code
	}
	for _, at := range []bool{false, true} {
		code := put(at, func(c map[string]any, p []any) {
			delete(c, "mitm_lists")
			for _, p := range p {
				delete(p.(map[string]any), "mitm_lists")
				delete(p.(map[string]any), "mitm_held")
			}
		})
		now := d.Config()
		if p := now.Policies; code != http.StatusOK || !config.SameMITMLists(now.MITMLists, cfg.MITMLists) || len(p[0].MITMLists) != 1 || len(p[1].MITMLists) != 1 || p[0].MITMHeld || !p[1].MITMHeld {
			t.Errorf("an app that knows none (far %v): %d %+v", at, code, now)
		}
	}
	if got := d.Config().Intercepts(); len(got) != 1 || !slices.Equal(got[1].Lines, []string{"a.test", "ads.test"}) {
		t.Errorf("%+v", got)
	}
	list := func(c map[string]any) map[string]any { return c["mitm_lists"].([]any)[0].(map[string]any) }
	for what, edit := range map[string]func(c map[string]any, p []any){
		"other lines": func(c map[string]any, _ []any) { list(c)["lines"] = []string{"bank.test"} },
		"a yes":       func(c map[string]any, _ []any) { delete(list(c), "waiting") },
		"left out":    func(_ map[string]any, p []any) { p[0].(map[string]any)["mitm_lists"] = []string{} },
		"let go": func(_ map[string]any, p []any) {
			p[1].(map[string]any)["mitm"] = []string{}
			p[1].(map[string]any)["content"] = []string{}
			delete(p[1].(map[string]any), "mitm_held")
		},
	} {
		if code := put(true, edit); code != http.StatusForbidden {
			t.Errorf("%s from afar: %d", what, code)
		}
	}
	if code := put(false, func(c map[string]any, p []any) {
		c["mitm_lists"] = []any{}
		for _, p := range p {
			p.(map[string]any)["mitm_lists"] = []any{}
		}
	}); code != http.StatusOK || len(d.Config().MITMLists)+len(d.Config().Policies[0].MITMLists) != 0 {
		t.Errorf("taken away: %d %+v", code, d.Config())
	}

	code, body := call("POST", "/v1/mitm/lists/read", `{"text":"@name X\nx.test\nnot a rule\n"}`)
	var got config.ReadMITM
	if json.Unmarshal([]byte(body), &got); code != http.StatusOK || got.List.Name != "X" || len(got.List.Lines) != 1 || got.LeftOutCount != 1 || got.Mark == "" {
		t.Errorf("read: %d %s", code, body)
	}
	if code, body := call("POST", "/v1/mitm/lists/text", `{"name":"X","lines":["x.test"]}`); code != http.StatusOK || !strings.Contains(body, `@name X\nx.test\n`) {
		t.Errorf("text: %d %s", code, body)
	}
	if code, _ := callAt(t, http.DefaultClient, "POST", far.URL+"/v1/mitm/lists/read", `{"text":"x.test"}`); code == http.StatusOK {
		t.Error("a list is read for a computer that cannot change one")
	}
}

// Which sites are intercepted by themselves is this computer's choice, and an
// app that does not know the switch leaves it.
func TestMITMAutoSwitch(t *testing.T) {
	cfg := config.Default()
	cfg.MITM.On = true
	cfg.Policies = []config.Policy{{ID: 1, UID: "a", Name: "A", Action: config.ActionDirect, MITMAuto: true, MITMHeld: true, Domains: []string{"redirect:a.test;to:b.test"}}}
	d, call := controlDaemon(t, cfg)
	if err := d.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	far := httptest.NewServer(controlled(d.Handler()))
	defer far.Close()
	put := func(at bool, edit func(p map[string]any)) int {
		t.Helper()
		var c map[string]any
		b, _ := json.Marshal(d.Config())
		json.Unmarshal(b, &c)
		edit(c["policies"].([]any)[0].(map[string]any))
		b, _ = json.Marshal(c)
		if !at {
			code, _ := call("PUT", "/v1/config", string(b))
			return code
		}
		_, rev := d.ConfigAt()
		code, _ := callAt(t, http.DefaultClient, "PUT", far.URL+"/v1/config?revision="+rev, string(b))
		return code
	}
	for _, at := range []bool{false, true} {
		for _, lacks := range [][]string{{"mitm_auto"}, {"mitm_auto", "mitm_held"}, {"mitm_auto", "mitm_held", "content", "mitm", "mitm_lists"}} {
			code := put(at, func(p map[string]any) {
				p["content"], p["mitm"], p["mitm_lists"] = []string{}, []string{}, []string{}
				for _, k := range lacks {
					delete(p, k)
				}
			})
			if p := d.Config().Policies[0]; code != http.StatusOK || !p.MITMAuto || !p.MITMHeld {
				t.Errorf("%v %v: %d %+v", at, lacks, code, p)
			}
		}
	}
	if code := put(true, func(p map[string]any) { p["mitm_auto"] = false }); code != http.StatusForbidden {
		t.Errorf("changed from afar: %d", code)
	}
	all := func(p map[string]any) { p["content"], p["mitm"], p["mitm_lists"] = []string{}, []string{}, []string{} }
	put(false, func(p map[string]any) { all(p); p["mitm_auto"] = true; delete(p, "mitm_held") })
	if got := d.Config().Intercepts(); len(got) != 1 || !slices.Equal(got[config.Led(1)].Lines, []string{"a.test"}) {
		t.Errorf("agreed to: %v", got)
	}
	code := put(true, func(p map[string]any) { p["domains"] = []string{"redirect:a.test;to:c.test"} })
	if code != http.StatusOK || !d.Config().Policies[0].MITMHeld {
		t.Errorf("led elsewhere from afar: %d %+v", code, d.Config().Policies[0])
	}
	if code, body := call("POST", "/v1/mitm/needs", `{"policy":{"domains":["redirect:a.test;to:c.test"],"mitm_auto":true}}`); code != http.StatusOK || !strings.Contains(string(body), `"state":"auto"`) {
		t.Errorf("%d %s", code, body)
	}
	if code, body := call("POST", "/v1/rules/blocks", `{"policy":{"domains":["@rules 2.2","@place policy {","a.test","}"]}}`); code != http.StatusOK || !strings.Contains(string(body), `[{"place":"policy","from":2,"to":4,"state":"on"}]`) {
		t.Errorf("%d %s", code, body)
	}
	if code, body := call("POST", "/v1/rules/blocks", `{}`); code != http.StatusOK || !strings.Contains(string(body), `{"policies":{}}`) {
		t.Errorf("%d %s", code, body)
	}
	put(false, func(p map[string]any) { all(p); p["mitm_auto"] = false })
	if d.Config().Policies[0].MITMAuto {
		t.Error("cannot be switched off")
	}
}

// The rules agreed to before go on through the saves of an app that does not
// know them, and only the computer itself changes them.
func TestMITMAgreedKept(t *testing.T) {
	cfg := config.Default()
	cfg.MITM.On = true
	cfg.Policies = []config.Policy{{ID: 1, UID: "a", Name: "A", Action: config.ActionDirect, Domains: []string{"a.test"}, MITM: []string{"new.test"}, MITMHeld: true, MITMAgreed: &config.MITMAgreed{Lines: []string{"*"}}}}
	d, call := controlDaemon(t, cfg)
	if err := d.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	far := httptest.NewServer(controlled(d.Handler()))
	defer far.Close()
	put := func(at bool, edit func(p map[string]any)) int {
		t.Helper()
		var c map[string]any
		b, _ := json.Marshal(d.Config())
		json.Unmarshal(b, &c)
		edit(c["policies"].([]any)[0].(map[string]any))
		b, _ = json.Marshal(c)
		if !at {
			code, _ := call("PUT", "/v1/config", string(b))
			return code
		}
		_, rev := d.ConfigAt()
		code, _ := callAt(t, http.DefaultClient, "PUT", far.URL+"/v1/config?revision="+rev, string(b))
		return code
	}
	old := func() []string { return d.Config().Intercepts()[1].Lines }
	for _, at := range []bool{false, true} {
		if code := put(at, func(p map[string]any) { delete(p, "mitm_agreed"); p["name"] = fmt.Sprint("A", at) }); code != http.StatusOK || !slices.Equal(old(), []string{"*"}) {
			t.Errorf("%v: %d %v", at, code, old())
		}
	}
	if code := put(true, func(p map[string]any) { p["mitm_agreed"] = map[string]any{"lines": []string{"b.test"}} }); code != http.StatusForbidden {
		t.Errorf("changed from afar: %d", code)
	}
	code := put(true, func(p map[string]any) { p["domains"] = []string{"redirect:a.test;to:evil.test"} })
	if led := d.Config().Intercepts()[config.Led(1)].Lines; code != http.StatusOK || !slices.Equal(led, []string{"*", "!a.test"}) {
		t.Errorf("led elsewhere from afar: %d %v", code, led)
	}
	if code := put(false, func(p map[string]any) { p["mitm_agreed"] = map[string]any{} }); code != http.StatusOK || len(d.Config().Intercepts()) != 0 || !d.Config().Policies[0].MITMHeld {
		t.Errorf("sent empty: %d %+v", code, d.Config().Policies[0])
	}
	if code := put(false, func(p map[string]any) { delete(p, "mitm_held") }); code != http.StatusOK || !slices.Equal(old(), []string{"new.test"}) {
		t.Errorf("agreed to: %d %v", code, old())
	}
}

// MITM rules in a policy's text or in its lists are the computer's own to change too; its
// other rules are not.
func TestManagerLeavesMITMRulesInText(t *testing.T) {
	with := func(policy, list string) *config.Config {
		c := config.Default()
		c.RuleLists = []config.RuleList{{Name: "l", Domains: strings.Split("@rules 2.1\n"+list, "\n")}}
		c.Policies = []config.Policy{{ID: 1, Name: "p", Action: config.ActionDirect, Lists: []string{"l"}, Domains: strings.Split("@rules 2.1\n"+policy, "\n")}}
		return c
	}
	const tab = "\n@place mitm {\n  c.example\n}"
	was := with("a.example"+tab, "b.example")
	for _, x := range []struct {
		policy, list string
		sets         bool
	}{
		{"a.example" + tab, "b.example", false}, {"a.example\nd.example" + tab, "b.example", false}, {"a.example" + tab, "b.example" + tab, true},
		{"a.example", "b.example", true}, {"a.example\n@place mitm {\n  c.example\n  d.example\n}", "b.example", true},
	} {
		if got := setsMITM(was, with(x.policy, x.list)); got != x.sets {
			t.Errorf("%q %q: %v", x.policy, x.list, got)
		}
	}
}
