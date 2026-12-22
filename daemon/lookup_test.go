package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/dnslookup"
)

// dnsServer answers every question for an address with addr.
func dnsServer(t *testing.T, addr [4]byte) string {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(b[:n]) != nil {
				continue
			}
			m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions,
				Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body: &dnsmessage.AResource{A: addr}}}}
			out, _ := m.Pack()
			pc.WriteTo(out, a)
		}
	}()
	return pc.LocalAddr().String()
}

// tunnelTo is a running tunnel whose connections go to a server of the
// test, whatever address they ask for.
type tunnelTo struct {
	running
	to    string
	dns   []netip.Addr
	asked chan string
}

func (t *tunnelTo) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	t.asked <- address
	return (&net.Dialer{}).DialContext(ctx, network, t.to)
}
func (t *tunnelTo) Has(a netip.Addr) bool { return a.Is4() }
func (t *tunnelTo) DNS() []netip.Addr     { return t.dns }
func (t *tunnelTo) Close()                {}

func TestLookupWays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.json")
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, Name: "Work", Enabled: true, Action: config.ActionDirect, Domains: []string{"work.example"}}}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	d, err := Start(path, resolverSys{newWatchSys()}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tun := &tunnelTo{to: dnsServer(t, [4]byte{198, 51, 100, 2}), dns: []netip.Addr{netip.MustParseAddr("10.0.0.53")}, asked: make(chan string, 4)}
	d.mu.Lock()
	d.tunnels["nl"] = tun
	d.mu.Unlock()
	real := dnsServer(t, [4]byte{198, 51, 100, 1})
	api := httptest.NewServer(d.Handler())
	defer api.Close()
	ask := func(q string) (int, dnslookup.Result, string) {
		t.Helper()
		resp, err := http.Post(api.URL+"/v1/lookup", "application/json", strings.NewReader(q))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var r struct {
			dnslookup.Result
			Error string `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, r.Result, r.Error
	}

	for _, via := range []string{"", "direct"} {
		code, r, no := ask(fmt.Sprintf(`{"name":"www.work.example","via":%q,"server":%q}`, via, real))
		if code != 200 || no != "" || len(r.Records) != 1 || r.Records[0].Data != "198.51.100.1" || r.Via != "direct" || r.Server != real {
			t.Errorf("via %q: %d %q %+v", via, code, no, r)
		}
		if want := map[string]string{"": "Work"}[via]; r.PolicyName != want {
			t.Errorf("via %q: policy %q", via, r.PolicyName)
		}
	}
	if rs := d.Records(); len(rs) != 1 || !rs[0].Lookup {
		t.Errorf("only the lookup the policies sent belongs in the activity: %+v", rs)
	}
	if _, r, no := ask(`{"name":"example.com","via":"nl"}`); no != "" || len(r.Records) != 1 || r.Records[0].Data != "198.51.100.2" || r.Via != "nl" || r.Server != "10.0.0.53:53" {
		t.Errorf("through the tunnel: %q %+v", no, r)
	}
	if to := <-tun.asked; to != "10.0.0.53:53" {
		t.Errorf("asked %s", to)
	}
	tun.dns = nil
	if _, r, _ := ask(`{"name":"example.com","via":"nl"}`); r.Server != "1.1.1.1:53" || <-tun.asked != "1.1.1.1:53" {
		t.Errorf("no resolver of its own: %+v", r)
	}
	// Never another way than the one asked for.
	for q, why := range map[string]string{
		`{"name":"example.com","via":"gone"}`:                           "no such tunnel",
		`{"name":"example.com","via":"nl","server":"2001:db8::1"}`:      "does not carry",
		`{"name":"example.com","via":"direct","server":"dns.example."}`: "must be an IP address",
	} {
		if code, _, no := ask(q); code != 400 || !strings.Contains(no, why) {
			t.Errorf("%s: %d %q", q, code, no)
		}
	}
	if len(tun.asked) != 0 {
		t.Error("the tunnel was asked")
	}
}

func TestLog(t *testing.T) {
	var passed int
	l := NewLog(func(string, ...any) { passed++ })
	first := l.seq
	for i := range logMax + 3 {
		l.Logf("line %d\n", i)
	}
	all := l.After(0)
	if len(all) != logMax || all[0].Text != "line 3" || all[logMax-1].Text != fmt.Sprintf("line %d", logMax+2) || passed != logMax+3 {
		t.Fatalf("%d lines, %+v … %+v, %d passed on", len(all), all[0], all[len(all)-1], passed)
	}
	if got := l.After(all[logMax-3].Seq); len(got) != 2 || got[0].Seq != all[logMax-2].Seq {
		t.Errorf("after: %+v", got)
	}
	if got := l.After(all[logMax-1].Seq); got == nil || len(got) != 0 {
		t.Errorf("nothing new: %v", got)
	}
	if got := l.After(first + 1e9); len(got) != logMax {
		t.Errorf("a line of an earlier helper: %d", len(got))
	}
	l.Logf("%s", strings.Repeat("é", logLineMax))
	if got := l.After(all[logMax-1].Seq); len(got) != 1 || len(got[0].Text) > logLineMax+3 || !strings.HasSuffix(got[0].Text, "é…") {
		t.Errorf("a long line: %d", len(got[0].Text))
	}
}

// The log is there while routing is stopped, too.
func TestLogsWhileStopped(t *testing.T) {
	r := httptest.NewRecorder()
	s := &Switch{log: NewLog(nil)}
	s.log.Logf("the interface could not be opened")
	s.Handler().ServeHTTP(r, httptest.NewRequest("GET", "/v1/logs", nil))
	if !strings.Contains(r.Body.String(), "could not be opened") {
		t.Error(r.Body)
	}
	r = httptest.NewRecorder()
	s.Handler().ServeHTTP(r, httptest.NewRequest("GET", "/v1/logs?after=x", nil))
	if r.Code != http.StatusBadRequest {
		t.Error(r.Code)
	}
}
