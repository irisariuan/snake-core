package policysync

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// roundOf does a round of the settings c with these policies in the cloud.
func roundOf(t *testing.T, c *config.Config, s State, cloud *Doc) *Result {
	t.Helper()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	n := 0
	r, err := Round{Config: c, State: s, Cloud: cloud, OwnSwitches: true, NewID: func() string { n++; return fmt.Sprint("new", n) }}.Do()
	if err != nil {
		t.Fatal(err)
	}
	if err := clone(r.Config).Validate(); err != nil {
		t.Fatal(err)
	}
	return r
}

func settings() *config.Config { return &config.Config{UseExits: true, Mode: config.ModeIsolated} }

func policyOf(t *testing.T, c *config.Config, uid string) config.Policy {
	t.Helper()
	i := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.UID == uid })
	if i < 0 {
		t.Fatalf("no policy %s", uid)
	}
	return c.Policies[i]
}

// What other devices have no say in stays out in any spelling.
func TestOtherSpelling(t *testing.T) {
	for _, extra := range []string{`"Mitm_Agreed":{"lines":["*"]}`, `"FROM":{"router":"r"}`, `"Only_Here":true`, `"content":[{"Sites":["x.example"]}]`} {
		d, err := Read([]byte(`{"format":9,"id":"d","count":1,"profiles":[],"folders":[],"lists":[],"exits":[],"global":{},"tunnels":{},"routers":{},
			"policies":[{"uid":"u","name":"P","exit":"direct","domains":["a.example"],"mitm":["*"],` + extra + `}]}`))
		if err != nil {
			t.Fatal(err)
		}
		_, err = Round{Config: settings(), Cloud: d, NewID: func() string { return "n" }}.Do()
		if !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v", extra, err)
		}
	}
}

func TestReadRefuses(t *testing.T) {
	doc := func(count, exits string) string {
		return `{"format":9,"id":"d","count":` + count + `,"profiles":[],"folders":[],"lists":[],"policies":[],"exits":[` + exits + `],"global":{},"tunnels":{},"routers":{}}`
	}
	for _, text := range []string{doc("-1", ""), doc("9223372036854775807", ""), doc("1", `{"uid":"block","kind":"direct"}`), doc("1", `{"uid":"direct"}`)} {
		if _, err := Read([]byte(text)); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v", text, err)
		}
	}
	if _, err := Read([]byte(doc("7", `{"uid":"e"}`))); err != nil {
		t.Error(err)
	}
}

// A router's list gives way to one of its name, and the settings that were
// given stay as they are.
func TestRouterListGivesWay(t *testing.T) {
	from := &config.Origin{Router: "r", Name: "Ads"}
	c := settings()
	c.Routers = []config.Router{{Key: "r", Name: "Home"}}
	c.RuleLists = []config.RuleList{{Name: "Ads", Domains: []string{"router.example"}, From: from}}
	c.Policies = []config.Policy{{ID: 1, Name: "Theirs", Action: config.ActionVia, Via: "r", Lists: []string{"Ads"}, From: &config.Origin{Router: "r", ID: 1}}}
	cloud := &Doc{Format: Format, ID: "d", Count: 1, Lists: []Fields{{"name": "Ads", "domains": []any{"own.example"}}},
		Policies: []Fields{{"uid": "u", "name": "Own", "exit": directID, "lists": []any{"Ads"}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(c)
	r := roundOf(t, c, State{}, cloud)
	if after, _ := json.Marshal(c); string(before) != string(after) {
		t.Errorf("the settings that were given changed:\n%s\n%s", before, after)
	}
	domains := func(p config.Policy) string {
		all, _ := listRules(r.Config, p.Lists[0])
		return strings.Join(all, " ")
	}
	if got := domains(policyOf(t, r.Config, "u")); got != "own.example" {
		t.Errorf("the shared policy takes %s", got)
	}
	if got := domains(policyOf(t, r.Config, "")); got != "router.example" {
		t.Errorf("the router's policy takes %s", got)
	}
}

// A site that another device puts in a rule list is new traffic for the MITM
// rules of the policies that use the list.
func TestListChangeWaits(t *testing.T) {
	c := settings()
	c.RuleLists = []config.RuleList{{Name: "L", Domains: []string{"a.example"}}}
	c.Policies = []config.Policy{{ID: 1, UID: "u", Name: "P", Exit: directID, Lists: []string{"L"}, MITM: []string{"*"}},
		{ID: 2, UID: "names", Name: "Q", Exit: directID, Lists: []string{"L"}, MITM: []string{"a.example"}}}
	first := roundOf(t, c, State{}, nil)
	cloud := first.Doc.clone()
	cloud.Count++
	cloud.Lists[0]["domains"] = []any{"a.example", "bank.example"}
	r := roundOf(t, first.Config, first.Done, cloud)
	if p := policyOf(t, r.Config, "u"); !p.MITMHeld || slices.Contains(r.Config.LinesInUse(p), "*") {
		t.Errorf("bank.example would be opened: held %v, in use %v", p.MITMHeld, r.Config.LinesInUse(p))
	}
	if policyOf(t, r.Config, "names").MITMHeld {
		t.Error("rules that are names of sites wait, though they say the same")
	}
	// Another name of the list is no other traffic.
	cloud.Lists[0] = Fields{"name": "L2", "domains": []any{"a.example"}}
	for _, p := range cloud.Policies {
		p["lists"] = []any{"L2"}
	}
	if p := policyOf(t, roundOf(t, first.Config, first.Done, cloud).Config, "u"); p.MITMHeld || p.Lists[0] != "L2" {
		t.Errorf("it waits for a new name: %v", p)
	}
}

func TestCountBeginsAnew(t *testing.T) {
	cloud := &Doc{Format: Format, ID: "d", Count: mostCounted}
	c := settings()
	c.Policies = []config.Policy{{ID: 1, UID: "u", Name: "P", Exit: directID, Domains: []string{"a.example"}}}
	if d := roundOf(t, c, State{}, cloud).Doc; d.Count != 1 || d.ID == "d" {
		t.Errorf("%s %d", d.ID, d.Count)
	}
}

// A MITM list that a router's policy uses stays here when another device
// deletes it, and does not go back to the others.
func TestDeletedMITMListStaysAway(t *testing.T) {
	c := settings()
	c.Routers = []config.Router{{Key: "r", Name: "Home"}}
	c.MITMLists = []config.MITMList{{Name: "M", Lines: []string{"a.example"}}}
	c.Policies = []config.Policy{{ID: 1, Name: "Theirs", Action: config.ActionVia, Via: "r", Domains: []string{"a.example"}, MITMLists: []string{"M"}, From: &config.Origin{Router: "r", ID: 1}}}
	r := roundOf(t, c, State{}, nil)
	cloud := r.Doc.clone()
	cloud.Count++
	cloud.MITMLists = nil
	for range 3 {
		r = roundOf(t, r.Config, r.Done, cloud)
		if r.Uploads || len(r.Doc.MITMLists) > 0 {
			t.Fatalf("it is back: %v", r.Doc.MITMLists)
		}
		if i := mitmList(r.Config.MITMLists, "M"); i < 0 || !r.Config.MITMLists[i].OnlyHere {
			t.Fatalf("the router's policy lost it: %v", r.Config.MITMLists)
		}
	}
}
