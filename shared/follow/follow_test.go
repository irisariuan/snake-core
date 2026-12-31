package follow

import (
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"slices"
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
	r, open, err := Ask(dev, router, " My\x00 Phone\n", Memory{}, "old", "", nil)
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
	want := Answer{Rev: pols.Rev(rt), Policies: &pols, Turn: turn.Public()}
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
	r2, _, _ := Ask(dev, router, "x", Memory{}, "", "", nil)
	bad, _ := want.Reply(r2, rt)
	if _, err := open(bad); err == nil {
		t.Error("took the answer to another request")
	}
	for _, state := range []string{Waiting, Refused, "new"} {
		lie := rep
		lie.State = state
		if _, err := open(lie); err == nil {
			t.Errorf("took an answer relabelled %s", state)
		}
		if _, err := open(Reply{State: state}); err == nil {
			t.Errorf("took %s without a signature", state)
		}
	}
	if a, err := open(Say(Refused, r, rt)); a != nil || err != nil {
		t.Errorf("refused: %v %v", a, err)
	}
	m := Memory{Session: "s", Seq: 7}
	again := SayAgain(m, r, rt)
	if a, err := open(again); a != nil || err != nil {
		t.Errorf("again: %v %v", a, err)
	}
	if r, _, _ := Ask(dev, router, "x", again.Memory, "", "", nil); r.Memory() != (Memory{"s", 8}) || r.Verify(router) != nil {
		t.Errorf("after again: %+v", r)
	}
	again.Memory.Seq++
	if _, err := open(again); err == nil {
		t.Error("took a changed memory")
	}
	if _, err := open(Say("new", r, rt)); err == nil {
		t.Error("took a state it does not know")
	}
	for _, box := range []string{"", "x", b64.EncodeToString(make([]byte, 32))} {
		if _, err := open(Reply{State: OK, Box: box, Data: rep.Data}.signed(r, rt)); err == nil {
			t.Errorf("took the box %q", box)
		}
		q := r
		q.Box = box
		if _, err := want.Reply(q, rt); err == nil {
			t.Errorf("answered the box %q", box)
		}
	}
	big := Answer{Policies: &Policies{Policies: []Policy{{Name: strings.Repeat("x", MaxBody)}}}}
	if _, err := big.Reply(r, rt); err == nil {
		t.Error("an answer nobody can read")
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
	good, _, _ := Ask(dev, router, "phone", Memory{}, "", "", nil)
	if good.Verify(elsewhere) == nil {
		t.Error("a request for one router counts at another")
	}
	for what, change := range map[string]func(*Request){
		"name":    func(r *Request) { r.Name = "tv" },
		"device":  func(r *Request) { _, r.Device = keys(t) },
		"box":     func(r *Request) { r.Box = r.Device },
		"rev":     func(r *Request) { r.Rev = "1" },
		"edit":    func(r *Request) { r.Edit = "AAAA" },
		"turn":    func(r *Request) { r.Turn = "AAAA" },
		"seq":     func(r *Request) { r.Seq++ },
		"nonce":   func(r *Request) { r.Nonce = "AAAA" },
		"session": func(r *Request) { r.Session = "AAAA" },
		"sig":     func(r *Request) { r.Sig = "" },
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
	r, _, err := Ask(dev, router, "phone", Memory{}, "", turn.Public(), &e)
	if err != nil {
		t.Fatal(err)
	}
	got, err := turn.Open(r, router)
	if err != nil || !reflect.DeepEqual(got, e) {
		t.Fatalf("%+v %v", got, err)
	}
	// Sent on by another device, under its own name.
	thief, name := keys(t)
	stolen := r
	stolen.Device = name
	stolen.Sig = b64.EncodeToString(ed25519.Sign(thief, stolen.message(router)))
	if err := stolen.Verify(router); err != nil {
		t.Fatal(err)
	}
	if _, err := turn.Open(stolen, router); err == nil {
		t.Error("one device's change counts as another's")
	}
	e.New.ID = 2
	if r, _, _ := Ask(dev, router, "phone", Memory{}, "", turn.Public(), &e); r.Verify(router) != nil {
		t.Fatal("not a good request")
	} else if _, err := turn.Open(r, router); err == nil {
		t.Error("a change of one policy into another")
	}
	e.New.ID = 1
	e.New.Name = strings.Repeat("x", MaxRequest)
	if _, _, err := Ask(dev, router, "phone", Memory{}, "", turn.Public(), &e); err == nil {
		t.Error("an edit the router does not read")
	}
	next, _ := NewTurn()
	if _, err := next.Open(r, router); err == nil {
		t.Error("an edit counts for the next turn too")
	}
	if _, err := (Turn{}).Open(Request{}, router); err == nil {
		t.Error("no turn, but an edit")
	}
	if _, _, err := Ask(dev, router, "phone", Memory{}, "", "", &e); err == nil {
		t.Error("an edit without a turn")
	}
	// A key that gives a known secret.
	if _, _, err := Ask(dev, router, "phone", Memory{}, "", b64.EncodeToString(make([]byte, 32)), &e); err == nil {
		t.Error("took the zero key")
	}
}

// What the router keeps and shows is short and clean, also when the device
// that signed it is not ours.
func TestVerifyLimits(t *testing.T) {
	dev, _ := keys(t)
	_, router := keys(t)
	for what, change := range map[string]func(*Request){
		"long name":  func(r *Request) { r.Name = strings.Repeat("x", NameMax+1) },
		"dirty name": func(r *Request) { r.Name = "a\u202eb" },
		"rev":        func(r *Request) { r.Rev = strings.Repeat("x", 65) },
		"box":        func(r *Request) { r.Box += "AAAA" },
		"turn":       func(r *Request) { r.Turn = strings.Repeat("A", 48) },
		"session":    func(r *Request) { r.Session = strings.Repeat("A", 48) },
		"seq":        func(r *Request) { r.Seq = maxSeq + 1 },
	} {
		r, _, _ := Ask(dev, router, "phone", Memory{}, "", "", nil)
		change(&r)
		r.Sig = b64.EncodeToString(ed25519.Sign(dev, r.message(router)))
		if r.Verify(router) == nil {
			t.Errorf("%s passes", what)
		}
	}
}

func TestSmallThings(t *testing.T) {
	if len(Code("x")) != 24 || Code("x") == Code("y") {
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
	for what, change := range map[string]func(*Policy){
		"id":        func(p *Policy) { p.ID++ },
		"name":      func(p *Policy) { p.Name = "x" },
		"selection": func(p *Policy) { p.Selection = "x" },
		"kill":      func(p *Policy) { p.KillSwitch = true },
		"drop":      func(p *Policy) { p.DropMode = "x" },
		"country":   func(p *Policy) { p.Country = "x" },
		"domains":   func(p *Policy) { p.Domains = nil },
		"asns":      func(p *Policy) { p.ASNs = []int{1} },
		"cidrs":     func(p *Policy) { p.CIDRs = []string{"x"} },
		"lists":     func(p *Policy) { p.Lists = []string{"x"} },
		"leak":      func(p *Policy) { p.Leak.BlockQUIC = true },
		"whole":     func(p *Policy) { p.Whole = true },
		"cname":     func(p *Policy) { p.IgnoreCNAME = true },
	} {
		c := a
		if change(&c); a.Same(c) {
			t.Errorf("%s makes no difference", what)
		}
	}
}

// A device that does not know of extensions gets no rule that names one, and
// one that does gets all.
func TestExtensionsOnTheWay(t *testing.T) {
	plain := Policies{Policies: []Policy{{ID: 4, Domains: []string{"a.example"}}}, Extensions: []Extension{{Name: "unused"}}}
	if s := plain.Sent(); len(s.Policies) != 1 || s.Scripted != nil || s.Order != nil || s.Extensions != nil {
		t.Errorf("%+v", s)
	}
	inHiss := Policies{Policies: []Policy{{ID: 4, Domains: []string{"@rules 2", `extension("x") -> route`}}}, Extensions: []Extension{{"x", "code"}}}
	if s := inHiss.Sent(); !reflect.DeepEqual(s, inHiss) || !reflect.DeepEqual(s.Whole(), inHiss) {
		t.Error(s)
	}
	p := Policies{Others: 1, Extensions: []Extension{{"x", "code"}}, Policies: []Policy{
		{ID: 9, Domains: []string{"!b.example", "extension:x"}},
		{ID: 2, Domains: []string{"a.example"}},
		{ID: 5, Domains: []string{"extension:x", "c.example", "extension:y", "extension:z"}},
		{ID: 6, Domains: []string{"extension:x"}},
		{ID: 1, Whole: true},
	}}
	before, _ := json.Marshal(p)
	s := p.Sent()
	b, _ := json.Marshal(s)
	var old struct{ Policies []Policy }
	if err := json.Unmarshal(b, &old); err != nil || len(old.Policies) != 3 || old.Policies[0].ID != 2 || !slices.Equal(old.Policies[1].Domains, []string{"c.example"}) || old.Policies[2].ID != 1 {
		t.Errorf("an older device: %+v %v", old, err)
	}
	var now Policies
	if err := json.Unmarshal(b, &now); err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(now.Whole()); string(got) != string(before) {
		t.Errorf("%s\n%s", got, before)
	}
	if after, _ := json.Marshal(p); string(after) != string(before) {
		t.Error("Sent changed what it was given")
	}
}
