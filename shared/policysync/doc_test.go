package policysync

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
)

const empty = `"policies":[],"profiles":[],"folders":[],"lists":[],"exits":[],"global":{},"tunnels":{},"routers":{}`

func TestRead(t *testing.T) {
	for _, c := range []struct {
		text string
		want error
	}{
		{`{"format":9,` + empty + `}`, nil},
		{`{"format":11,"policies":3}`, ErrNewer},
		{`{"format":8,` + empty + `}`, ErrOlder},
		{`{"format":9}`, ErrUnreadable},
		{`{` + empty + `}`, ErrUnreadable},
		{`{"format":9,` + strings.Replace(empty, `"exits":[]`, `"exits":null`, 1) + `}`, ErrUnreadable},
		{`{"format":9,` + strings.Replace(empty, `"policies":[]`, `"policies":[{"name":"A"}]`, 1) + `}`, ErrUnreadable},
		{`{"format":9,` + strings.Replace(empty, `"profiles":[]`, `"profiles":[{"uid":"f1","name":" "}]`, 1) + `}`, ErrUnreadable},
		{`nothing`, ErrUnreadable},
		{`{"format":9,"Policies":[],` + empty + `}`, ErrUnreadable},
		{`{"format":9,"MITM_LIſTS":[],` + empty + `}`, ErrUnreadable},
		{`{"format":9,"vault":{"key":""},` + empty + `}`, ErrUnreadable},
		{`{"format":9,"vault":{"key":"","data":""},` + empty + `}`, nil},
		{`{"format":9,` + strings.Replace(empty, `"global":{}`, `"global":{"a":[1e999]}`, 1) + `}`, ErrUnreadable},
		{`{"format":9,` + strings.Replace(empty, `"tunnels":{}`, `"tunnels":{"t":{"name":"A"}}`, 1) + `}`, ErrUnreadable},
		{`{"format":9,` + strings.Replace(empty, `"routers":{}`, `"routers":{"r":null}`, 1) + `}`, ErrUnreadable},
	} {
		if _, err := Read([]byte(c.text)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.text, err, c.want)
		}
	}
}

func TestReadTidies(t *testing.T) {
	d, err := Read([]byte(`{"format":9,` + strings.NewReplacer(
		`"policies":[]`, `"policies":[{"uid":"a","folder":"De\u0301ja\u0300","only_here":true,"rules_here":{"domains":["x"]},"later":null,"number":1.5},{"uid":"a","name":"twice"}]`,
		`"folders":[]`, `"folders":[{"name":"D\u00e9j\u00e0"}]`).Replace(empty) + `}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.Data()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"format":9,"policies":[{"folder":"Déjà","number":1.5,"uid":"a"}],"profiles":[],"folders":[{"name":"Déjà"}],"lists":[],"mitm_lists":[],"extensions":[],"exits":[],"global":{},"tunnels":{},"routers":{}}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}

// What a merge is made of stays as it was: a round uses it again.
func TestMergeChangesNothing(t *testing.T) {
	for n := range uint64(500) {
		q := randomQuestion(rand.New(rand.NewPCG(n, 9)))
		text := func() (out string) {
			for _, d := range []*Doc{q.Base, q.Mine, q.Theirs} {
				b, err := d.clone().Data()
				if err != nil {
					t.Fatal(err)
				}
				out += string(b) + "\n"
			}
			return out
		}
		before := text()
		q.answer()
		if after := text(); after != before {
			t.Fatalf("case %d:\n%s\n%s", n, before, after)
		}
	}
}

func TestShorter(t *testing.T) {
	for _, c := range []struct {
		in, want string
		n        int
	}{{"abc", "abc", 3}, {"abc", "ab", 2}, {"ae\u0301", "a", 3}, {"日本", "日", 5}} {
		if got := shorter(c.in, c.n); got != c.want {
			t.Errorf("shorter(%q, %d) = %q", c.in, c.n, got)
		}
	}
}

func TestGroupFoldersInALoop(t *testing.T) {
	c := config.Config{
		Folders:  []config.Folder{{Name: "A", Parent: "B"}, {Name: "B", Parent: "A"}, {Name: "C", Parent: "none"}},
		Policies: []config.Policy{{ID: 1, Folder: "A"}, {ID: 2}, {ID: 3, Folder: "B"}, {ID: 2}},
	}
	groupFolders(&c)
	if len(c.Policies) != 4 || c.Policies[2].ID != 2 || c.Policies[3].ID != 2 || len(c.Folders) != 3 {
		t.Errorf("%+v", c)
	}
}

// Fields that are called like the parts of a policy stay what they are.
func TestUnitsKeepOddFields(t *testing.T) {
	way := Fields{"a": "b"}
	f := Fields{"kind": "router", "router": "r", "way": way, "leak/dns": "x", "=": "y", "exits": Fields{"": "e"}, "at_routers": Fields{"": "z"}, "leak": Fields{"": "1", "dns_server": "2"}}
	if got := unitsOf(f).fields(); !got.same(f) || len(way) != 1 {
		t.Errorf("%v", got)
	}
}

// Two devices that never met, with many policies in the same folders.
func TestArrangeIsQuick(t *testing.T) {
	doc := func(id string) *Doc {
		d := &Doc{Format: Format}
		for i := range 100 {
			d.Folders = append(d.Folders, Fields{"name": fmt.Sprint("F", i)})
		}
		for i := range 200 {
			f := Fields{"uid": fmt.Sprint(id, i), "name": fmt.Sprint(id, i), "enabled": true, "folder": fmt.Sprint("F", i%100)}
			if id == "b" {
				f["domains"] = []any{"a.example"}
			}
			d.Policies = append(d.Policies, f)
		}
		return d
	}
	start := time.Now()
	Merge{Mine: doc("b"), Theirs: doc("a"), NewID: func() string { return "new" }}.Do()
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("it took %v", took)
	} else {
		t.Log(took)
	}
}

func TestAsks(t *testing.T) {
	a := asks("sorter")
	for line, want := range map[string]bool{
		"extension:Sorter;is:games": true, "extension\u00a0[onfail=block] :\u2003sorter": true, "extension:sorter2": false,
		"my-extension:sorter": false, "extension:sorter-2": false, "sorter.example": false, "extension:sorter2 extension:sorter": true,
	} {
		if got := a.in(&Doc{Policies: []Fields{{"domains": []any{line}}}}); got != want {
			t.Errorf("%q: %v", line, got)
		}
	}
	if !a.in(&Doc{Policies: []Fields{{"mitm": []any{`x.example; run: "sorter"`}}}}) {
		t.Error("run: is not found")
	}
}

// Apple's apps read no null here.
func TestAnEmptyVaultHasData(t *testing.T) {
	b, err := (&Doc{Format: Format, Vault: &Sealed{}}).Data()
	if err != nil || !strings.Contains(string(b), `"vault":{"key":"","data":""}`) {
		t.Errorf("%s %v", b, err)
	}
}

<<<<<<< HEAD
// A MITM tab in Hiss names an extension, and takes in no line kept here.
=======
// A MITM tab in Hiss names an extension, and a line kept here does not come before
// its first line.
>>>>>>> origin/main
func TestHissTab(t *testing.T) {
	tab := []string{"@rules 2", `a.example -> run("guard")`}
	if p := (config.Policy{MITM: tab}); !asks("guard").uses(p) || asks("guar").uses(p) {
		t.Error("the extension")
	}
	was := config.Policy{MITM: []string{"mine.example", "b.example"}, RulesHere: &config.RulesHere{MITM: []string{"mine.example"}}}
<<<<<<< HEAD
	if p := addingHere(config.Policy{MITM: tab}, was); !slices.Equal(p.MITM, tab) || p.RulesHere != nil {
=======
	if p := addingHere(config.Policy{MITM: tab}, was); !config.IsHiss(p.MITM) || p.RulesHere == nil {
>>>>>>> origin/main
		t.Errorf("%+v", p)
	}
}

// A tab in Hiss that ends as the policy takes other traffic ends as a whole, also
// what it opened by itself but for its lines with !.
func TestHissTabEnds(t *testing.T) {
	of := func(rules ...string) *config.Config {
		c := config.Default()
		c.Policies = []config.Policy{{ID: 1, Domains: append([]string{"@rules 2", "old.example -> redirect(new.example)"}, rules...), MITMAuto: true, MITM: []string{"@rules 2", "!old.example", "b.example"}}}
		return c
	}
	was, now := of(), of("c.example")
	p := now.Policies[0]
	p.MITMHeld = true
	if p = goingOn(now, p, was, &was.Policies[0]); p.MITMAgreed != nil || !p.MITMHeld {
		t.Errorf("%+v", p.MITMAgreed)
	}
	p = was.Policies[0]
	p.MITMHeld = true
	if p = goingOn(was, p, was, &was.Policies[0]); p.MITMHeld {
		t.Error("the same waits")
	}
}

// Rules that begin to count beside all traffic give "*" in the MITM tab their sites.
func TestRulesBeginToCount(t *testing.T) {
	c := config.Default()
	old := config.Policy{ID: 1, AllTraffic: true, Domains: []string{"bank.example"}}
	p := old
	if p.AllTrafficRules = true; sameTraffic(c, p, c, old) || !sameTraffic(c, old, c, old) {
		t.Error("it asks nobody")
	}
}
