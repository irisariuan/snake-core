package follow

import (
	"crypto/ed25519"
	"reflect"
	"strings"
	"testing"
)

func keys(t *testing.T) (priv ed25519.PrivateKey, pub string) {
	t.Helper()
	p, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k, b64.EncodeToString(p)
}

func TestAskAndAnswer(t *testing.T) {
	dev, _ := keys(t)
	rt, router := keys(t)
	r, open, err := Ask(dev, router, " My\x00 Phone\n", "old", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "My Phone" {
		t.Errorf("name %q", r.Name)
	}
	if err := r.Verify(router); err != nil {
		t.Fatal(err)
	}
	pols := Policies{Policies: []Policy{{ID: 3, Name: "Streaming", Enabled: true, Tunnels: []Tunnel{{"wgx1", "Tokyo"}}, Domains: []string{"secret.example"}}}}
	turn, _ := NewTurn()
	want := Answer{Rev: pols.Rev(), Policies: &pols, Turn: turn.Public()}
	rep, err := want.Reply(r, rt)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := b64.DecodeString(rep.Data); strings.Contains(string(b), "secret.example") {
		t.Error("the answer can be read on the way")
	}
	got, err := open(rep)
	if err != nil || !reflect.DeepEqual(*got, want) {
		t.Fatalf("%+v %v", got, err)
	}

	// Another router's answer, and an answer to another request.
	other, _ := keys(t)
	if bad, _ := want.Reply(r, other); bad.Sig != "" {
		if _, err := open(bad); err == nil {
			t.Error("took an answer signed by another router")
		}
	}
	r2, _, _ := Ask(dev, router, "x", "", "", nil)
	bad, _ := want.Reply(r2, rt)
	if _, err := open(bad); err == nil {
		t.Error("took the answer to another request")
	}
	rep.Data = b64.EncodeToString([]byte("something else, long enough"))
	if _, err := open(rep); err == nil {
		t.Error("took a changed answer")
	}
}

func TestVerifyRefuses(t *testing.T) {
	dev, _ := keys(t)
	_, router := keys(t)
	_, elsewhere := keys(t)
	good, _, _ := Ask(dev, router, "phone", "", "", nil)
	if good.Verify(elsewhere) == nil {
		t.Error("a request for one router counts at another")
	}
	for what, change := range map[string]func(*Request){
		"name":   func(r *Request) { r.Name = "tv" },
		"device": func(r *Request) { _, r.Device = keys(t) },
		"box":    func(r *Request) { r.Box = r.Device },
		"rev":    func(r *Request) { r.Rev = "1" },
		"edit":   func(r *Request) { r.Edit = "AAAA" },
		"turn":   func(r *Request) { r.Turn = "AAAA" },
		"nonce":  func(r *Request) { r.Nonce = "AAAA" },
		"sig":    func(r *Request) { r.Sig = "" },
	} {
		r := good
		change(&r)
		if r.Verify(router) == nil {
			t.Errorf("a changed %s passes", what)
		}
	}
}

func TestEdit(t *testing.T) {
	dev, _ := keys(t)
	_, router := keys(t)
	turn, _ := NewTurn()
	e := Edit{Base: Policy{ID: 1, Name: "A"}, New: Policy{ID: 1, Name: "A", Domains: []string{"b.example"}}}
	r, _, err := Ask(dev, router, "phone", "", turn.Public(), &e)
	if err != nil {
		t.Fatal(err)
	}
	got, err := turn.Open(r, router)
	if err != nil || !reflect.DeepEqual(got, e) {
		t.Fatalf("%+v %v", got, err)
	}
	next, _ := NewTurn()
	if _, err := next.Open(r, router); err == nil {
		t.Error("an edit counts for the next turn too")
	}
	if _, err := (Turn{}).Open(Request{}, router); err == nil {
		t.Error("no turn, but an edit")
	}
	if _, _, err := Ask(dev, router, "phone", "", "", &e); err == nil {
		t.Error("an edit without a turn")
	}
	// A key that gives a known secret.
	if _, _, err := Ask(dev, router, "phone", "", b64.EncodeToString(make([]byte, 32)), &e); err == nil {
		t.Error("took the zero key")
	}
}

func TestSmallThings(t *testing.T) {
	if len(Code("x")) != 9 || Code("x") == Code("y") {
		t.Error("code")
	}
	if n := CleanName(strings.Repeat("é", 100)); len([]rune(n)) != NameMax {
		t.Errorf("name of %d letters", len([]rune(n)))
	}
	if string(message("a", "bc")) == string(message("ab", "c")) {
		t.Error("two lists, one message")
	}
	a, b := Policy{ID: 1, Domains: []string{"x"}}, Policy{ID: 1, Domains: []string{"x"}, Enabled: true, Tunnels: []Tunnel{{ID: "wgc1"}}}
	if !a.Same(b) {
		t.Error("being on makes a difference")
	}
	b.Leak.BlockQUIC = true
	if a.Same(b) {
		t.Error("leak protection makes none")
	}
}
