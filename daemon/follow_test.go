package daemon

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/follow"
)

// routerPolicies are a router's: one whose tunnel is on the device too, one
// with one of two tunnels here, one whose tunnel is only on the router, and
// one for all traffic.
func routerPolicies() follow.Policies {
	jp, us, uk := follow.Tunnel{ID: "wgc1", Name: "Japan"}, follow.Tunnel{ID: "wgc2", Name: "America"}, follow.Tunnel{ID: "ovpnc1", Name: "Britain"}
	return follow.Policies{MayEdit: true, Others: 2, Lists: []follow.List{{Name: "Films", Domains: []string{"films.example"}}},
		Policies: []follow.Policy{
			{ID: 3, Name: "Anime", Enabled: true, Tunnels: []follow.Tunnel{jp}, Selection: "priority", DropMode: "reject", Domains: []string{"anime.example"}, Lists: []string{"Films"}, Leak: follow.Leak{BlockDoT: true}},
			{ID: 1, Name: "Both", Enabled: true, Tunnels: []follow.Tunnel{jp, us}, Selection: "speed", Domains: []string{"both.example"}},
			{ID: 7, Name: "News", Enabled: false, Tunnels: []follow.Tunnel{uk}, Domains: []string{"news.example"}, Offered: true, Content: true},
			{ID: 8, Name: "Rest", Enabled: true, Whole: true, Tunnels: []follow.Tunnel{us}, Domains: []string{"drop:ads.example"}},
		}}
}

const testRouter = "cm91dGVyLWtleS1yb3V0ZXIta2V5LXJvdXRlci1rZXk="

func followConfig() *config.Config {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "a", Name: " japan", Type: config.TypeWireGuard}, {ID: "home", Name: "Home", Type: config.TypeSnakey}}
	c.Routers = []config.Router{{Key: testRouter, Name: "Flat"}}
	c.RuleLists = []config.RuleList{{Name: "Films", Domains: []string{"mine.example"}}}
	c.Policies = []config.Policy{{ID: 1, Name: "Mine", Enabled: true, Tunnels: []string{"a"}, Domains: []string{"mine.example"}, Lists: []string{"Films"}}}
	return c
}

func fitted(t *testing.T, c *config.Config, m map[string]*followed) (*config.Config, map[string]*followed) {
	t.Helper()
	before, _ := json.Marshal(c)
	out, next := fit(c, m, false, false)
	if after, _ := json.Marshal(c); string(after) != string(before) {
		t.Fatal("fit changed the configuration it was given")
	}
	if err := out.Validate(); err != nil {
		t.Fatal(err)
	}
	again, _ := fit(out, next, true, false)
	if err := again.Validate(); err != nil || !sameConfig(again, out) {
		x, _ := json.MarshalIndent(out, "", " ")
		y, _ := json.MarshalIndent(again, "", " ")
		t.Fatalf("a second time: %v\n%s\n%s", err, x, y)
	}
	return out, next
}

func policyNamed(t *testing.T, c *config.Config, name string) config.Policy {
	t.Helper()
	for _, p := range c.Policies {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no policy %q", name)
	return config.Policy{}
}

func names(c *config.Config) (out []string) {
	for _, p := range c.Policies {
		out = append(out, p.Name)
	}
	return
}

func TestFollowedPolicies(t *testing.T) {
	c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: routerPolicies()}})
	if got := names(c); !slices.Equal(got, []string{"Mine", "Anime", "Both", "News", "Rest"}) {
		t.Fatalf("policies %v", got)
	}
	prof, ok := c.Profile(m[testRouter].Profile)
	if !ok || prof.Name != "Flat" || prof.From == nil || prof.From.Router != testRouter {
		t.Fatalf("profile %+v", prof)
	}
	anime, both, news, rest := policyNamed(t, c, "Anime"), policyNamed(t, c, "Both"), policyNamed(t, c, "News"), policyNamed(t, c, "Rest")
	if !slices.Equal(prof.Policies, []int{anime.ID, both.ID, rest.ID}) {
		t.Errorf("in the profile: %v", prof.Policies)
	}
	if anime.Enabled || anime.Folder != "Flat" || anime.From == nil || anime.From.ID != 3 {
		t.Errorf("anime %+v", anime)
	}
	if anime.Action != config.ActionTunnel || !slices.Equal(anime.Tunnels, []string{"a"}) || config.On(anime.KillSwitch) || anime.AtRouters[testRouter].Action != config.PlaceRouterDecides {
		t.Errorf("anime %+v", anime)
	}
	if !config.On(both.KillSwitch) || both.Selection != config.SelectSpeed {
		t.Errorf("a policy that lacks a tunnel: %+v", both)
	}
	// Neither a tunnel of its own nor one to the router: never directly.
	if news.Action != config.ActionBlock || news.OtherRouters.Action != config.ActionBlock || rest.Action != config.ActionBlock {
		t.Errorf("news %+v\nrest %+v", news, rest)
	}
	if !rest.AllTraffic || !rest.AllTrafficRules || len(rest.Domains) != 1 {
		t.Errorf("rest %+v", rest)
	}
	// The router's list has another name here, the person's stays.
	if l, ok := c.List("Films"); !ok || l.From != nil || l.Domains[0] != "mine.example" {
		t.Errorf("list %+v", l)
	}
	if l, ok := c.List(anime.Lists[0]); !ok || l.Name != "Films (Flat)" || l.From == nil || l.Domains[0] != "films.example" {
		t.Errorf("list %+v", l)
	}

	// With a tunnel to the router, they go through it.
	c.Routers[0].Tunnel = "home"
	c, m = fitted(t, c, m)
	news = policyNamed(t, c, "News")
	if news.Action != config.ActionVia || news.Via != testRouter || news.ViaFallback != config.FallbackBlock || news.AtRouters[testRouter].RouterPolicy != "News" {
		t.Errorf("news %+v", news)
	}
	if rest = policyNamed(t, c, "Rest"); rest.Action != config.ActionVia || rest.AtRouters[testRouter].Action != config.PlaceRouterDecides {
		t.Errorf("rest %+v", rest)
	}
	// The person's choice for a tunnel wins.
	m[testRouter].Tunnels = map[string]string{"ovpnc1": "a", "wgc1": followBlock, "wgc2": followBlock}
	c, m = fitted(t, c, m)
	if p := policyNamed(t, c, "News"); p.Action != config.ActionTunnel || p.Tunnels[0] != "a" {
		t.Errorf("news %+v", p)
	}
	if p := policyNamed(t, c, "Anime"); p.Action != config.ActionBlock {
		t.Errorf("anime %+v", p)
	}
	m[testRouter].Tunnels = nil

	// The person's switches and places in the list stay, whatever else an app
	// sends does not.
	prof, _ = c.Profile(m[testRouter].Profile)
	prof.Policies = []int{both.ID, news.ID, 1}
	c.Policies[1], c.Policies[0] = c.Policies[0], c.Policies[1]
	for i := range c.Policies {
		if p := &c.Policies[i]; p.From != nil {
			p.From, p.Folder, p.Domains = nil, "Here", []string{"changed.example"}
		}
	}
	c.ProfileSwitches = false // an app that does not know it
	c, m = fitted(t, c, m)
	prof, _ = c.Profile(m[testRouter].Profile)
	slices.Sort(prof.Policies)
	if !slices.Equal(prof.Policies, []int{1, both.ID, news.ID}) {
		t.Errorf("in the profile: %v", prof.Policies)
	}
	if got := names(c); !slices.Equal(got, []string{"Anime", "Mine", "Both", "News", "Rest"}) {
		t.Errorf("policies %v", got)
	}
	if p := policyNamed(t, c, "Anime"); p.Folder != "Flat" || p.Domains[0] != "anime.example" || p.From == nil {
		t.Errorf("anime %+v", p)
	}

	// The router turns one off, one on that the person had on already,
	// takes one away and has a new one.
	next := routerPolicies()
	next.Policies[1].Enabled = false // Both: off here too
	next.Policies = append(next.Policies[1:], follow.Policy{ID: 9, Name: "New", Enabled: true, Tunnels: next.Policies[0].Tunnels, Domains: []string{"new.example"}})
	next.Lists = nil
	m[testRouter].Policies = next
	c, m = fitted(t, c, m)
	if got := names(c); !slices.Equal(got, []string{"Both", "Mine", "News", "Rest", "New"}) {
		t.Errorf("policies %v", got)
	}
	added := policyNamed(t, c, "New")
	prof, _ = c.Profile(m[testRouter].Profile)
	slices.Sort(prof.Policies)
	if !slices.Equal(prof.Policies, []int{1, news.ID, added.ID}) || added.Folder != "Flat" {
		t.Errorf("in the profile: %v, %+v", prof.Policies, added)
	}
	if _, ok := c.List("Films (Flat)"); ok {
		t.Error("the router's list stayed")
	}

	// An app's own policy with the number of one it deleted is the person's.
	taken := *c
	taken.Policies = slices.Clone(c.Policies)
	for i, p := range taken.Policies {
		if p.ID == added.ID {
			taken.Policies[i] = config.Policy{ID: added.ID, Name: "Own", Action: config.ActionDirect, Domains: []string{"own.example"}}
		}
	}
	got, _ := fitted(t, &taken, m)
	if p := policyNamed(t, got, "Own"); p.ID != added.ID || p.From != nil {
		t.Errorf("own %+v", p)
	}
	if p := policyNamed(t, got, "New"); p.ID == added.ID {
		t.Errorf("new %+v", p)
	}

	// A copy from before there was a profile does not end following, nor
	// lose what the person added to it.
	stale := followConfig()
	stale.Policies = append(stale.Policies, config.Policy{ID: news.ID, Name: "Own", Action: config.ActionDirect, Domains: []string{"own.example"}})
	stale.Profiles = []config.Profile{{ID: m[testRouter].Profile, Name: "Work", Policies: []int{1}}}
	for _, c := range []*config.Config{followConfig(), stale} {
		got, left := fitted(t, c, m)
		prof, _ := got.Profile(left[testRouter].Profile)
		if len(left) != 1 || len(got.Policies) != len(c.Policies)+4 || len(got.Profiles) != len(c.Profiles)+1 || prof.Name != "Flat" {
			t.Errorf("an old copy: %v, %+v, %d", names(got), got.Profiles, len(left))
		}
		for _, p := range got.Policies[:len(c.Policies)] {
			if p.From != nil {
				t.Errorf("the person's %q was taken", p.Name)
			}
		}
	}
	// Deleting the profile does, and its policies go.
	gone, _ := copyConfig(c)
	gone.Profiles = nil
	for i := range gone.Policies {
		gone.Policies[i].From = nil
	}
	if got, left := fitted(t, gone, m); len(left) != 0 || !slices.Equal(names(got), []string{"Mine"}) {
		t.Errorf("without its profile: %v, %d", names(got), len(left))
	}
	// Without the router they stay, and what went through it is refused,
	// whatever the app made of them.
	lone, _ := copyConfig(c)
	lone.Routers = nil
	for i := range lone.Policies {
		if p := &lone.Policies[i]; p.Name == "News" {
			p.Action, p.Via, p.AtRouters, p.OtherRouters, p.KillSwitch = config.ActionDirect, "", nil, config.Place{}, nil
		}
	}
	got, left := fitted(t, lone, m)
	if p := policyNamed(t, got, "News"); len(left) != 0 || p.From != nil || p.Action != config.ActionBlock || p.OtherRouters.Action != config.ActionBlock || len(p.AtRouters) != 0 {
		t.Errorf("without the router: %+v, %d", p, len(left))
	}
}

// The folder of a router's policies holds those and nothing else.
func TestFollowedFolder(t *testing.T) {
	folder := func(c *config.Config, name string) *config.Folder {
		t.Helper()
		for i := range c.Folders {
			if c.Folders[i].Name == name {
				return &c.Folders[i]
			}
		}
		t.Fatalf("no folder %q in %+v", name, c.Folders)
		return nil
	}
	in := func(c *config.Config) (out []string) {
		for _, p := range c.Policies {
			out = append(out, p.Folder+"/"+p.Name)
		}
		return
	}
	c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: routerPolicies()}})
	if f := folder(c, "Flat"); f.From == nil || f.From.Router != testRouter {
		t.Fatalf("folder %+v", f)
	}

	// What an app puts in it goes where the folder is, what it takes out
	// comes back; its settings are dropped, its switch and place stay.
	c.Folders = append(c.Folders, config.Folder{Name: "Outer"}, config.Folder{Name: "Inner", Parent: "Flat"})
	f := folder(c, "Flat")
	f.Parent, f.Off, f.Tunnels = "Outer", true, []string{"a"}
	for i := range c.Policies {
		switch p := &c.Policies[i]; p.Name {
		case "Mine":
			p.Folder = "Flat"
		case "News":
			p.Folder = "Inner"
		}
	}
	c, m = fitted(t, c, m)
	if got := in(c); !slices.Equal(got, []string{"Flat 2/Mine", "Flat/Anime", "Flat/Both", "Flat/News", "Flat/Rest"}) {
		t.Errorf("policies %v", got)
	}
	if f := folder(c, "Flat"); f.From == nil || !f.Off || f.Parent != "Outer" || len(f.Tunnels) != 0 {
		t.Errorf("folder %+v", f)
	}
	if f := folder(c, "Flat 2"); !f.Off || f.Parent != "Outer" || !slices.Equal(f.Tunnels, []string{"a"}) || f.From != nil {
		t.Errorf("the person's: %+v", f)
	}
	if f := folder(c, "Inner"); f.Parent != "Flat 2" || f.From != nil {
		t.Errorf("inner %+v", f)
	}

	// An app that does not know the mark drops it; one that does renames.
	folder(c, "Flat").From = nil
	c, m = fitted(t, c, m)
	folder(c, "Flat").Name = "Home"
	c, m = fitted(t, c, m)
	if got := in(c); !slices.Equal(got, []string{"Flat 2/Mine", "Home/Anime", "Home/Both", "Home/News", "Home/Rest"}) || folder(c, "Home").From == nil || len(c.Folders) != 4 {
		t.Errorf("renamed: %v, %+v", got, c.Folders)
	}

	// A one-time copy does not go in it.
	c.Routers[0].Name = "Home"
	if got := CopyPolicies(c, testRouter, []router.CopyPolicy{{Name: "Copy"}}); got[0].Folder != "Home 2" {
		t.Errorf("copied into %q", got[0].Folder)
	}

	// From before there was such a folder: the one they are in, unless it
	// has something of the person.
	for _, mixed := range []bool{false, true} {
		old, _ := copyConfig(c)
		folder(old, "Home").From = nil
		for i := range old.Policies {
			old.Policies[i].Folder = "Home"
			if p := &old.Policies[i]; p.From == nil && !mixed {
				p.Folder = ""
			}
		}
		was := m[testRouter].clone()
		was.Folder = ""
		got, _ := fitted(t, old, map[string]*followed{testRouter: was})
		want := "Home"
		if mixed {
			want = "Home 2"
		}
		if p := policyNamed(t, got, "Anime"); p.Folder != want || folder(got, want).From == nil {
			t.Errorf("mixed %v: %v", mixed, in(got))
		}
	}

	// It goes with the profile, and is the person's without the router.
	gone, _ := copyConfig(c)
	gone.Profiles = nil
	got, _ := fitted(t, gone, m)
	if len(got.Folders) != 3 || !slices.Equal(in(got), []string{"Flat 2/Mine"}) {
		t.Errorf("without its profile: %v, %+v", in(got), got.Folders)
	}
	lone, _ := copyConfig(c)
	lone.Routers = nil
	got, _ = fitted(t, lone, m)
	if f := folder(got, "Home"); f.From != nil || policyNamed(t, got, "Anime").Folder != "Home" {
		t.Errorf("without the router: %+v", f)
	}
}

// What another folder has off stays off when the policies come together, and
// a folder is one router's.
func TestFollowedFolderFound(t *testing.T) {
	c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: routerPolicies()}})
	prof := c.Profiles[0].ID
	runs := func(c *config.Config) (out []string) {
		x, _ := c.Profile(prof)
		for _, p := range c.Policies {
			if c.On(p, x) {
				out = append(out, p.Name)
			}
		}
		return
	}
	before := runs(c)
	if len(before) < 2 {
		t.Fatalf("on: %v", before)
	}
	// One in a folder that is off, the others in one that is on.
	old, _ := copyConfig(c)
	old.Folders = append(old.Folders, config.Folder{Name: "Parked", Off: true})
	for i := range old.Folders {
		old.Folders[i].From = nil
	}
	for i := range old.Policies {
		if old.Policies[i].Name == before[0] {
			old.Policies[i].Folder = "Parked"
		}
	}
	for _, name := range []string{"", "Flat"} {
		was := m[testRouter].clone()
		was.Folder = name
		if got, _ := fitted(t, old, map[string]*followed{testRouter: was}); !slices.Equal(runs(got), before[1:]) {
			t.Errorf("folder %q: on %v, want %v", name, runs(got), before[1:])
		}
	}

	// Also when the router switched it on meanwhile.
	was := m[testRouter].clone()
	was.On[c.Policies[slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.Name == before[0] })].From.ID] = false
	if got, _ := fitted(t, old, map[string]*followed{testRouter: was}); !slices.Equal(runs(got), before[1:]) {
		t.Errorf("switched on at the router: on %v, want %v", runs(got), before[1:])
	}
	// Renamed by an app that does not know the mark, with a new folder of the
	// old name; and moved out of the folder, which is the person's now.
	for _, to := range []string{"Home", ""} {
		old, _ := copyConfig(c)
		for i := range old.Policies {
			if old.Policies[i].From != nil {
				old.Policies[i].Folder = to
			}
		}
		old.Folders = []config.Folder{{Name: "Home"}, {Name: "Flat", Off: true}}
		if got, _ := fitted(t, old, m); !slices.Equal(runs(got), before) {
			t.Errorf("moved to %q: on %v, want %v", to, runs(got), before)
		}
	}

	// Its folder stays its own, off as it is, while the router has no
	// policies for this device.
	m[testRouter].Policies = follow.Policies{}
	c, m = fitted(t, c, m)
	c.Folders[0].Off, c.Folders[0].From = true, nil
	c, m = fitted(t, c, m)
	m[testRouter].Policies = routerPolicies()
	if got, _ := fitted(t, c, m); len(runs(got)) != 0 || len(got.Folders) != 1 {
		t.Errorf("back in a folder that is off: on %v, folders %+v", runs(got), got.Folders)
	}
	m[testRouter].Policies = follow.Policies{}

	// The name of a folder that is gone is free for the person.
	c.Folders = nil
	c, m = fitted(t, c, m)
	c.Folders = []config.Folder{{Name: "Flat", Settings: config.Settings{KillSwitch: config.Ptr(true)}}}
	if c, _ = fitted(t, c, m); c.Folders[0].From != nil || c.Folders[0].KillSwitch == nil {
		t.Errorf("the person's folder was taken: %+v", c.Folders)
	}

	// Two routers: one's folder gets the name of the other's.
	const other = "other"
	cfg := &config.Config{Folders: []config.Folder{{Name: "B", From: &config.Origin{Router: testRouter}}}}
	all := map[string]found{testRouter: {}, other: {}}
	findFolders(cfg, all, map[string]*followed{testRouter: {Folder: "A"}, other: {Folder: "B"}})
	if all[testRouter].folder != "B" || all[other].folder != "" {
		t.Errorf("folders %q and %q", all[testRouter].folder, all[other].folder)
	}
}

// A followed policy becomes the person's own, instead of the router's or
// beside it, and does what it did.
func TestMakeOwn(t *testing.T) {
	c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: routerPolicies()}})
	before := policyNamed(t, c, "Anime")
	is := func(c *config.Config, id int) (config.Policy, bool) {
		i := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.ID == id })
		x, _ := c.Profile(m[testRouter].Profile)
		return c.Policies[i], c.On(c.Policies[i], x)
	}
	change := func(c *config.Config, m map[string]*followed, do func(*config.Config, map[string]*followed) error) (*config.Config, map[string]*followed) {
		t.Helper()
		c, _ = copyConfig(c)
		m = cloneFollowed(m)
		if err := do(c, m); err != nil {
			t.Fatal(err)
		}
		return fitted(t, c, m)
	}
	names := func(c *config.Config) (out []string) {
		for _, p := range c.Policies {
			out = append(out, p.Folder+"/"+p.Name)
		}
		return
	}

	one, m1 := change(c, m, func(c *config.Config, m map[string]*followed) error { return makeOwn(c, m, before.ID, false) })
	own, on := is(one, before.ID)
	if own.From != nil || !on || own.Folder != "" || !slices.Equal(own.Domains, before.Domains) || !slices.Equal(own.Tunnels, before.Tunnels) || config.On(own.KillSwitch) != config.On(before.KillSwitch) {
		t.Errorf("own %+v, on %v", own, on)
	}
	if got := names(one); !slices.Equal(got, []string{"/Mine", "/Anime", "Flat/Both", "Flat/News", "Flat/Rest"}) {
		t.Errorf("policies %v", got)
	}
	// Its list does not change with the router any more, and that of the
	// router, which no other policy uses, is gone.
	if l, ok := one.List(own.Lists[0]); !ok || l.From != nil || !slices.Equal(l.Domains, []string{"films.example"}) || len(one.RuleLists) != 2 {
		t.Errorf("list %+v of %+v", l, one.RuleLists)
	}
	info := (&followStore{Routers: m1}).info(one, nil).Follows[0]
	if !slices.Equal(info.Own, []FollowOwn{{3, "Anime"}}) {
		t.Errorf("own of the router's %+v", info.Own)
	}
	// Edited, and the router sends all of its policies again.
	one.Policies[1].Name, one.Policies[1].Domains = "My anime", []string{"else.example"}
	one, m1 = fitted(t, one, m1)
	if got := names(one); len(got) != 5 || got[1] != "/My anime" {
		t.Errorf("after the router's answer: %v", got)
	}
	back, _ := change(one, m1, bringBack(testRouter, 3))
	if p := policyNamed(t, back, "Anime"); p.From == nil || p.Folder != "Flat" || p.ID == before.ID || len(back.Policies) != 6 {
		t.Errorf("brought back: %+v", names(back))
	}

	// Beside it.
	two, m2 := change(c, m, func(c *config.Config, m map[string]*followed) error { return makeOwn(c, m, before.ID, true) })
	if p, on := is(two, before.ID); p.From == nil || on {
		t.Errorf("the router's: %+v, on %v", p, on)
	}
	if p, on := is(two, two.Policies[1].ID); p.Name != "Anime" || p.From != nil || !on || len(m2[testRouter].Own) != 0 {
		t.Errorf("own: %+v, on %v", p, on)
	}

	// Its place: never between the router's.
	for _, x := range []struct {
		name string
		keep bool
		want []string
	}{
		{"Both", false, []string{"/Mine", "/Both", "Flat/Anime", "Flat/News", "Flat/Rest"}},
		{"Both", true, []string{"/Mine", "/Both", "Flat/Anime", "Flat/Both", "Flat/News", "Flat/Rest"}},
		{"Rest", false, []string{"/Mine", "Flat/Anime", "Flat/Both", "Flat/News", "/Rest"}},
		{"Rest", true, []string{"/Mine", "Flat/Anime", "Flat/Both", "Flat/News", "Flat/Rest", "/Rest"}},
	} {
		got, _ := change(c, m, func(c *config.Config, m map[string]*followed) error {
			return makeOwn(c, m, policyNamed(t, c, x.name).ID, x.keep)
		})
		if !slices.Equal(names(got), x.want) {
			t.Errorf("%s, keep %v: %v", x.name, x.keep, names(got))
		}
	}
	// One that takes all traffic: the first stays the first, another goes behind.
	for name, want := range map[string][]string{
		"Anime": {"/Mine", "/Anime", "Flat/Both", "Flat/News", "Flat/Rest"},
		"Both":  {"/Mine", "Flat/Anime", "Flat/News", "Flat/Rest", "/Both"},
	} {
		all, _ := copyConfig(c)
		states := cloneFollowed(m)
		i := slices.IndexFunc(all.Policies, func(p config.Policy) bool { return p.Name == name })
		all.Policies[i].AllTraffic = true
		if err := makeOwn(all, states, all.Policies[i].ID, false); err != nil || !slices.Equal(names(all), want) {
			t.Errorf("%s for all traffic: %v, %v", name, names(all), err)
		}
	}

	// From a folder that is off nothing comes on.
	for _, keep := range []bool{false, true} {
		off, _ := copyConfig(c)
		off.Folders[0].Off = true
		off, moff := fitted(t, off, m)
		got, _ := change(off, moff, func(c *config.Config, m map[string]*followed) error { return makeOwn(c, m, before.ID, keep) })
		if p, on := is(got, got.Policies[1].ID); p.From != nil || on {
			t.Errorf("from a folder that is off: %+v, on %v", p, on)
		}
	}

	// The folder that the router's is in may be off: it stays there.
	outer, _ := copyConfig(c)
	outer.Folders = append(outer.Folders, config.Folder{Name: "Outer", Off: true})
	outer.Folders[0].Parent = "Outer"
	outer, mouter := fitted(t, outer, m)
	outer, _ = change(outer, mouter, func(c *config.Config, m map[string]*followed) error { return makeOwn(c, m, before.ID, false) })
	outer.Folders[slices.IndexFunc(outer.Folders, func(f config.Folder) bool { return f.Name == "Outer" })].Off = false
	if p, on := is(outer, before.ID); p.Folder != "Outer" || !on {
		t.Errorf("in the outer folder: %+v, on %v", p, on)
	}

	// Following ends and the router's policies go: the own one goes on. The
	// choice for a tunnel that is not shown stays.
	rest := policyNamed(t, c, "Rest").ID
	ends, mends := change(c, m, func(c *config.Config, m map[string]*followed) error { return makeOwn(c, m, rest, false) })
	mends[testRouter].Tunnels = map[string]string{"wgc2": "a", "ovpnc1": "a"}
	mends[testRouter].Own[1] = []string{"left out too"}
	ends, mends = fitted(t, ends, mends)
	ends, mends = change(ends, mends, setFollowTunnels(testRouter, map[string]string{"ovpnc1": ""}))
	if got := mends[testRouter].Tunnels; len(got) != 1 || got["wgc2"] != "a" {
		t.Errorf("choices %v", got)
	}
	ends.Policies[0].Enabled = false
	for i := range ends.Profiles {
		ends.Profiles[i].Policies = append(ends.Profiles[i].Policies, 1)
	}
	ends.Profiles = append(ends.Profiles, config.Profile{ID: 90, Name: "Work", Policies: []int{rest}})
	ends, _ = change(ends, mends, stopFollowing(testRouter, true))
	if p := policyNamed(t, ends, "Rest"); !p.Enabled || len(ends.Policies) != 2 || policyNamed(t, ends, "Mine").Enabled {
		t.Errorf("after the end: %+v", ends.Policies)
	}

	// A copy from before, with the marks: the policy is the person's.
	_, mold := change(c, m, func(c *config.Config, m map[string]*followed) error { return makeOwn(c, m, before.ID, false) })
	if got, _ := fitted(t, c, mold); policyNamed(t, got, "Anime").From != nil || len(got.Policies) != 5 {
		t.Errorf("an old copy: %v", names(got))
	}

	// The router's id belongs to another policy meanwhile; or it was gone
	// for a while, or renamed.
	f := mold[testRouter]
	f.Policies = follow.Policies{}
	f.heardOwn()
	f.Policies = routerPolicies()
	f.Policies.Policies[0].Name = "Cartoons"
	if f.heardOwn(); f.Own[3] == nil {
		t.Error("renamed, and it came back")
	}
	f.Own[8] = routerMarks(f.Policies.Policies[3])
	f.Policies.Policies[3].Name = "All"
	if f.heardOwn(); f.Own[8] == nil {
		t.Error("renamed one with a drop rule, and it came back")
	}
	f.Policies.Policies[3].Domains = nil
	f.Own[8] = routerMarks(f.Policies.Policies[3])
	f.Policies.Policies[3].Name = "Everything"
	if f.heardOwn(); f.Own[8] == nil {
		t.Error("renamed one without rules, and it came back")
	}
	f.Policies.Policies[0].Name, f.Policies.Policies[0].Domains = "Bank", []string{"bank.example"}
	if f.heardOwn(); f.Own[3] != nil {
		t.Error("another policy of that id is left out")
	}

	// The person's own is no policy of the router.
	if err := makeOwn(one, m1, 1, false); err == nil {
		t.Error("made a policy of the person their own")
	}
	// All of them, and the profile deleted: the person's stay.
	all, mall := c, m
	for _, p := range c.Policies[1:] {
		all, mall = change(all, mall, func(c *config.Config, m map[string]*followed) error { return makeOwn(c, m, p.ID, false) })
	}
	all.Profiles = nil
	if all, mall = fitted(t, all, mall); len(all.Policies) != 5 || len(mall) != 0 {
		t.Errorf("left: %v, %v", names(all), mall)
	}
}

// An app that drops the marks renames, or sends names or lists from before
// the router changed them.
func TestFollowedUnmarked(t *testing.T) {
	c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: routerPolicies()}})
	prof, _ := c.Profile(m[testRouter].Profile)
	prof.Policies = prof.Policies[1:] // Anime is off
	c, m = fitted(t, c, m)
	unmark := func(c *config.Config) *config.Config {
		c, err := copyConfig(c)
		if err != nil {
			t.Fatal(err)
		}
		for i := range c.Policies {
			c.Policies[i].From = nil
		}
		for i := range c.Profiles {
			c.Profiles[i].From = nil
		}
		for i := range c.RuleLists {
			c.RuleLists[i].From = nil
		}
		return c
	}
	old := unmark(c)
	x := unmark(c)
	x.Policies[1].Name, x.Profiles[0].Name = "Cartoons", "My flat"
	got, left := fitted(t, x, m)
	if !slices.Equal(names(got), names(c)) || len(got.Profiles) != 1 || got.Profiles[0].Name != "My flat" || left[testRouter] == nil {
		t.Errorf("renamed: %v %+v", names(got), got.Profiles)
	}
	next := routerPolicies()
	next.Policies[0].Name = "Anime 2"
	next.Lists[0].Domains = []string{"films2.example"}
	m[testRouter].Policies = next
	c, m = fitted(t, c, m)
	got, _ = fitted(t, old, m)
	if !sameConfig(got, c) {
		t.Errorf("an old copy: %v, %+v, %+v", names(got), got.Profiles, got.RuleLists)
	}
	// A list of the person with the name of the router's stays.
	x = unmark(c)
	x.RuleLists[1].Domains = []string{"own.example"}
	got, _ = fitted(t, x, m)
	if l, _ := got.List("Films (Flat)"); l.From != nil || l.Domains[0] != "own.example" || len(got.RuleLists) != 3 || got.RuleLists[2].Domains[0] != "films2.example" {
		t.Errorf("lists %+v", got.RuleLists)
	}
	// A policy without rules has another name, and one that the router has
	// no more does not come back with an old copy.
	x = unmark(c)
	for i := range x.Policies {
		if p := &x.Policies[i]; p.Name == "Rest" {
			p.Name, p.Domains, p.AllTrafficRules = "Everything", nil, false
		}
	}
	bare := routerPolicies()
	bare.Policies = bare.Policies[3:]
	bare.Policies[0].Domains, bare.Lists = nil, nil
	m2 := cloneFollowed(m)
	m2[testRouter].Policies = bare
	c2, m2 := fitted(t, c, m2)
	got, _ = fitted(t, x, m2)
	if !slices.Equal(names(c2), []string{"Mine", "Rest"}) || policyNamed(t, got, "Rest").From == nil || slices.Contains(names(got), "Everything") {
		t.Errorf("%v, %v", names(c2), names(got))
	}
	if got, _ = fitted(t, c, m2); !slices.Equal(names(got), names(c2)) {
		t.Errorf("an old copy with marks: %v", names(got))
	}
	// The profile has another name and none of the policies: there is a new
	// one, and following goes on.
	x = unmark(c)
	x.Profiles[0].Name, x.Profiles[0].Policies = "Mine now", []int{1}
	if got, left := fitted(t, x, m); left[testRouter] == nil || len(got.Profiles) != 2 || got.Profiles[1].From == nil || len(got.Profiles[1].Policies) != 3 {
		t.Errorf("%+v", got.Profiles)
	}
	// Without the profile and the policies it is over when the app knew
	// the configuration as it is.
	if got, left := fit(followConfig(), m, true, false); len(left) != 0 || len(got.Policies) != 1 {
		t.Errorf("deleted at once: %v", names(got))
	}
	// Two routers with the same names, and a copy from before both.
	const second = "c2Vjb25kLXJvdXRlci1rZXktc2Vjb25kLXJvdXRlci0="
	both := followConfig()
	both.Routers = append(both.Routers, config.Router{Key: second, Name: "Flat"})
	c2, m2 = fitted(t, both, map[string]*followed{testRouter: {Policies: routerPolicies()}})
	m2[second] = &followed{Policies: routerPolicies()}
	c2, m2 = fitted(t, c2, m2)
	for _, x := range []*config.Config{both, unmark(c2)} {
		got, left := fitted(t, x, m2)
		from := map[string]int{}
		for _, p := range got.Policies {
			if p.From != nil {
				from[p.From.Router]++
			}
		}
		if from[second] != 4 || from[testRouter] != 4 || len(got.Policies) != 9 || len(got.Profiles) != 2 || len(got.RuleLists) != 3 || left[second].Profile == left[testRouter].Profile {
			t.Errorf("two routers: %v %+v %+v", names(got), got.Profiles, got.RuleLists)
		}
	}
	// No policy for this device: stopping works all the same.
	c, m = fitted(t, c, map[string]*followed{testRouter: {}})
	if err := stopFollowing(testRouter, true)(c, m); err != nil || len(m) != 0 || len(c.Profiles) != 1 {
		t.Errorf("%v %d %+v", err, len(m), c.Profiles)
	}
	c = followConfig()
	c, m = fitted(t, c, map[string]*followed{testRouter: {}})
	if err := stopFollowing(testRouter, true)(c, m); err != nil || len(m) != 0 || len(c.Profiles) != 0 {
		t.Errorf("%v %d %+v", err, len(m), c.Profiles)
	}
}

// What an app changes in a followed policy becomes a change of the
// router's.
func TestFollowEdit(t *testing.T) {
	c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: routerPolicies()}})
	f := m[testRouter]
	edit := func(name string, change func(*config.Policy)) (follow.Edit, error) {
		now := policyNamed(t, c, name)
		want := now
		change(&want)
		return f.edit(c, now, want)
	}
	if e, err := edit("Both", func(p *config.Policy) { p.Enabled, p.Folder = true, "x" }); err != nil || !e.Base.Same(e.New) {
		t.Errorf("nothing of the router's: %+v %v", e, err)
	}
	e, err := edit("Rest", func(p *config.Policy) {
		p.Name, p.KillSwitch, p.Domains = "Rest 2", config.Ptr(true), append([]string{"drop:more.example"}, p.Domains...)
		p.Leak.BlockQUIC, p.Leak.IPv6, p.Leak.DNSServer = config.Ptr(true), config.LeakIPv6Block, "192.0.2.53"
	})
	if err != nil || e.New.Name != "Rest 2" || !slices.Equal(e.New.Domains, []string{"drop:more.example", "drop:ads.example"}) || len(e.New.CIDRs) != 0 ||
		!e.New.Leak.BlockQUIC || !e.New.Leak.BlockIPv6 || e.New.Leak.DNSServer != "192.0.2.53" || e.Base.Name != "Rest" || !e.New.Whole {
		t.Errorf("%+v %v", e.New, err)
	}
	// "speed" of the router is not changed by what it became here.
	if e, err := edit("Both", func(p *config.Policy) { p.Country = "US" }); err != nil || e.New.Selection != "speed" || e.New.Country != "US" || e.New.KillSwitch {
		t.Errorf("%+v %v", e.New, err)
	}
	if e, err := edit("Both", func(p *config.Policy) { p.Lists = []string{"Films (Flat)"} }); err != nil || !slices.Equal(e.New.Lists, []string{"Films"}) {
		t.Errorf("%+v %v", e.New, err)
	}
	// On here whatever the router says: it does not go off there.
	saved, _ := c.SavedRouter(testRouter)
	for i, p := range f.Policies.Policies {
		here := policyNamed(t, c, p.Name)
		_, err := edit(p.Name, func(w *config.Policy) { w.KillSwitch = config.Ptr(!config.On(here.KillSwitch)) })
		if forced := f.killForced(c, saved, p); forced != (err != nil) || forced && !config.On(here.KillSwitch) {
			t.Errorf("kill switch of %d %s: forced %v, %v", i, p.Name, forced, err)
		}
	}
	// A tunnel deleted since is no choice any more.
	f.Tunnels = map[string]string{f.Policies.Policies[0].Tunnels[0].ID: "gone"}
	in := (&followStore{Routers: m}).info(c, nil)
	if got := in.Follows[0].Tunnels; got[0].Choice != "" {
		t.Errorf("%+v", got)
	}
	for what, change := range map[string]func(*config.Policy){
		"a list of the device": func(p *config.Policy) { p.Lists = []string{"Films"} },
		"tunnels":              func(p *config.Policy) { p.Tunnels = []string{"home"} },
		"apps":                 func(p *config.Policy) { p.Apps = []string{"app:/x"} },
		"all traffic":          func(p *config.Policy) { p.AllTraffic = !p.AllTraffic },
		"where it goes":        func(p *config.Policy) { p.Action = config.ActionDirect },
	} {
		if _, err := edit("Both", change); err == nil {
			t.Errorf("%s: no error", what)
		}
	}
}

// Stopping does not wait for a router that does not answer, and a router
// that does not is asked less and less.
func TestFollowSilentRouter(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0") // takes connections, says nothing
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := followConfig()
	cfg.Routers[0].Tunnel = "home"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{path: filepath.Join(t.TempDir(), "client.json"), sys: fakeSys{}, eng: engine.New(fakeSys{}), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1), tunnels: map[string]running{"home": loopTunnel{}}, errs: map[string]string{}}
	defer d.life.end()
	d.rememberRouter(testRouter, netip.MustParseAddrPort(l.Addr().String()), nil)
	done := make(chan error, 1)
	go func() { done <- d.Follow(context.Background(), testRouter, "") }()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		d.follow.mu.Lock()
		on := d.askLocked(testRouter).cancel != nil
		d.follow.mu.Unlock()
		if on {
			break
		}
		if time.Now().After(end) {
			t.Fatal("not asked")
		}
	}
	start := time.Now()
	if err := d.StopFollowing(testRouter, true); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || time.Since(start) > 5*time.Second {
		t.Fatalf("stopped after %s: %v", time.Since(start), err)
	}
	if v := d.Status().Follows; len(v) != 0 {
		t.Fatalf("%+v", v)
	}
	// followClient finds no way: that fails at once.
	cfg.Routers[0].Tunnel = ""
	for _, want := range []time.Duration{askRetry, 2 * askRetry, 4 * askRetry} {
		d.follow.store = &followStore{Key: d.follow.store.Key, Routers: map[string]*followed{testRouter: {}}}
		d.lookFollow(testRouter, false)
		if got := d.askLocked(testRouter).wait; got != want {
			t.Fatalf("wait %s, want %s", got, want)
		}
	}
}

// A device follows a router: it waits for the owner, takes the policies
// over, keeps up with them, changes one there and stops.
func TestFollowRouter(t *testing.T) {
	poll := followPoll
	followPoll = 5 * time.Millisecond
	defer func() { followPoll = poll }()
	f, err := routertest.Start(router.Info{Version: "v2.2.0", Flows: true, Policies: []router.Policy{}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	key := f.PublicKey()
	cfg := followConfig()
	cfg.Routers[0].Key, cfg.RouterPort = key, int(f.Addr().Port())
	cfg.Tunnels = cfg.Tunnels[:1]
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "client.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	sys := fakeSys{gw: f.Addr().Addr()}
	d := &Daemon{path: path, sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1), tunnels: map[string]running{}, errs: map[string]string{}}
	defer d.life.end()
	call := func(h http.Handler, method, path string, body any, want int) string {
		t.Helper()
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(string(b))))
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	h := d.Handler()
	view := func() FollowView {
		if v := d.Status().Follows; len(v) == 1 {
			return v[0]
		}
		return FollowView{}
	}
	await := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
			d.CheckHome(context.Background())
			if time.Now().After(end) {
				t.Fatalf("%s: %+v", what, view())
			}
		}
	}
	ask := map[string]any{"router": key, "name": "My phone"}
	if got := call(h, "POST", "/v1/follow", ask, 400); !strings.Contains(got, "join its network") {
		t.Fatal(got)
	}
	d.CheckHome(context.Background())
	if got := call(h, "POST", "/v1/follow", ask, 400); !strings.Contains(got, "too old") {
		t.Fatal(got)
	}
	f.SetFollow(follow.Waiting, follow.Policies{})
	call(h, "POST", "/v1/follow", ask, 200)
	if v := view(); v.State != FollowWaiting || v.Profile != 0 {
		t.Fatalf("%+v", v)
	}
	var in FollowInfo
	json.Unmarshal([]byte(call(h, "GET", "/v1/follow", nil, 200)), &in)
	if in.Name != "My phone" || in.Code == "" || len(in.Follows) != 1 {
		t.Fatalf("%+v", in)
	}
	// Stopped while waiting: the owner's yes comes too late.
	call(h, "POST", "/v1/follow/stop", map[string]any{"router": key}, 200)
	f.SetFollow(follow.OK, routerPolicies())
	time.Sleep(30 * time.Millisecond)
	if n := len(d.Config().Profiles); n != 0 || view().State != "" {
		t.Fatalf("stopped, but %d profiles, %+v", n, view())
	}

	f.SetFollow(follow.Waiting, follow.Policies{})
	call(h, "POST", "/v1/follow", ask, 200)
	rev := d.Status().ConfigRevision
	f.SetFollow(follow.OK, routerPolicies())
	await("the owner's yes", func() bool { return view().State == FollowOK })
	if v := view(); !v.MayEdit || v.Profile == 0 || v.Checked.IsZero() || d.Status().ConfigRevision == rev {
		t.Fatalf("%+v", v)
	}
	if got := names(d.Config()); len(got) != 5 {
		t.Fatalf("policies %v", got)
	}
	json.Unmarshal([]byte(call(h, "GET", "/v1/follow", nil, 200)), &in)
	if x := in.Follows[0]; x.Others != 2 || len(x.Tunnels) != 3 || x.Tunnels[0].Now != "a" || x.Tunnels[1].Now != followBlock || len(x.Policies) != 3 || len(x.Policies[0].Notes) != 1 {
		t.Fatalf("%+v", x)
	}
	if fi, err := os.Stat(path + followFile); err != nil || fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("%v %v", fi, err)
	}

	// The router's change arrives with a look at the network, also after
	// it restarted.
	due := func() { d.followsAgain(); d.CheckHome(context.Background()) }
	p := routerPolicies()
	p.Policies[0].Domains = []string{"anime.example", "more.example"}
	f.SetFollow(follow.OK, p)
	f.ForgetSession()
	due()
	await("the router's change", func() bool { return len(policyNamed(t, d.Config(), "Anime").Domains) == 2 })

	// What cannot be used changes nothing, and is said.
	p.Policies = slices.Clone(p.Policies)
	p.Policies[0].Domains = []string{"re:("}
	f.SetFollow(follow.OK, p)
	due()
	await("bad policies", func() bool { return view().Problem != "" })
	if got := policyNamed(t, d.Config(), "Anime").Domains; len(got) != 2 {
		t.Fatalf("anime: %v", got)
	}
	f.SetFollow(follow.OK, routerPolicies())
	due()
	await("good ones again", func() bool { return view().Problem == "" && len(policyNamed(t, d.Config(), "Anime").Domains) == 1 })

	// A change from here.
	base := policyNamed(t, d.Config(), "Anime")
	want := base
	want.Domains = []string{"other.example"}
	call(h, "POST", "/v1/follow/edit", map[string]any{"base": base, "policy": want}, 200)
	if got, _ := f.Followed(); got.Policies[0].Domains[0] != "other.example" {
		t.Fatalf("at the router: %+v", got.Policies[0])
	}
	if got := policyNamed(t, d.Config(), "Anime").Domains[0]; got != "other.example" {
		t.Fatalf("here: %v", got)
	}
	// Not one that the app made from older policies, whether this device
	// has the newer ones or not.
	want.Domains, want.Name = base.Domains, "Cartoons"
	if got := call(h, "POST", "/v1/follow/edit", map[string]any{"base": base, "policy": want}, 400); !strings.Contains(got, "meanwhile") {
		t.Fatal(got)
	}
	base = policyNamed(t, d.Config(), "Anime")
	want = base
	p = routerPolicies()
	p.Policies[0].Domains = []string{"third.example"}
	f.SetFollow(follow.OK, p)
	want.Domains = []string{"fourth.example"}
	if got := call(h, "POST", "/v1/follow/edit", map[string]any{"base": base, "policy": want}, 400); !strings.Contains(got, "somebody else") {
		t.Fatal(got)
	}
	// Nor without the owner's leave.
	p.MayEdit = false
	f.SetFollow(follow.OK, p)
	base = policyNamed(t, d.Config(), "Anime")
	want = base
	want.Domains = []string{"fourth.example"}
	call(h, "POST", "/v1/follow/edit", map[string]any{"base": base, "policy": want}, 400)

	// An app that saves a followed policy otherwise is told to read again.
	c, _ := copyConfig(d.Config())
	c.Policies[1].Domains = nil
	made, err := d.SetConfigAt(c, d.Status().ConfigRevision)
	if err != nil || made == d.Status().ConfigRevision || len(policyNamed(t, d.Config(), "Anime").Domains) != 1 {
		t.Fatalf("%q %v", made, err)
	}

	// What comes after the person stopped it, or from a core that has
	// ended, changes nothing.
	q := routerPolicies()
	if err := d.heard("another", follow.OK, &follow.Answer{Rev: "x", Policies: &q}); err == nil {
		t.Fatal("followed a router that nobody asked for")
	}

	// The tunnels of the router.
	call(h, "POST", "/v1/follow/tunnels", map[string]any{"router": key, "tunnels": map[string]string{"wgc2": "nope"}}, 400)
	call(h, "POST", "/v1/follow/tunnels", map[string]any{"router": key, "tunnels": map[string]string{"wgc2": "a"}}, 200)
	if p := policyNamed(t, d.Config(), "Rest"); p.Action != config.ActionTunnel {
		t.Fatalf("rest %+v", p)
	}

	// One made the person's own, and brought back.
	id := policyNamed(t, d.Config(), "Rest").ID
	call(h, "POST", "/v1/follow/own", map[string]any{"id": id}, 200)
	if p := policyNamed(t, d.Config(), "Rest"); p.From != nil || p.ID != id {
		t.Fatalf("own %+v", p)
	}
	call(h, "POST", "/v1/follow/own", map[string]any{"id": id}, 400)
	call(h, "POST", "/v1/follow/back", map[string]any{"router": key, "id": 8}, 200)
	c, _ = copyConfig(d.Config())
	if c.Policies = slices.DeleteFunc(c.Policies, func(p config.Policy) bool { return p.ID == id }); len(c.Policies) != 5 {
		t.Fatalf("brought back: %v", names(c))
	}
	if _, err := d.SetConfigAt(c, d.Status().ConfigRevision); err != nil {
		t.Fatal(err)
	}

	// Taken off the router's list: the policies stay, nothing is asked.
	f.SetFollow(follow.Refused, follow.Policies{})
	due()
	await("the owner's no", func() bool { return view().State == FollowRefused })
	_, asked := f.Followed()
	due()
	if _, n := f.Followed(); n != asked || len(d.Config().Policies) != 5 || view().MayEdit {
		t.Fatalf("after the no: %d requests, %v", n-asked, names(d.Config()))
	}

	// Asked again, and the profile deleted before the owner decided.
	f.SetFollow(follow.Waiting, follow.Policies{})
	call(h, "POST", "/v1/follow", ask, 200)
	c, _ = copyConfig(d.Config())
	profiles := c.Profiles
	c.Profiles = nil
	if _, err := d.SetConfigAt(c, d.Status().ConfigRevision); err != nil || len(profiles) != 1 {
		t.Fatal(err)
	}
	f.SetFollow(follow.OK, routerPolicies())
	time.Sleep(30 * time.Millisecond)
	if n := names(d.Config()); len(n) != 1 || view().State != "" {
		t.Fatalf("deleted, but %v, %+v", n, view())
	}
	call(h, "POST", "/v1/follow", ask, 200)
	f.SetFollow(follow.Refused, follow.Policies{})
	due()
	await("the owner's no", func() bool { return view().State == FollowRefused })

	// The same from the file alone, where the policies stay when following
	// ends.
	off, err := NewOffline(path, NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	if v := off.Status().Follows; len(v) != 1 || v[0].State != FollowRefused {
		t.Fatalf("offline %+v", v)
	}
	call(off.Handler(), "POST", "/v1/follow", ask, 400)
	c = off.Config()
	c.Policies[1].Domains = nil
	if err := off.SetConfig(c); err != nil || len(policyNamed(t, off.Config(), "Anime").Domains) != 1 {
		t.Fatalf("offline: %v", err)
	}
	call(off.Handler(), "POST", "/v1/follow/stop", map[string]any{"router": key}, 200)
	if c := off.Config(); len(c.Policies) != 5 || policyNamed(t, c, "Anime").From != nil || c.Profiles[0].From != nil || len(off.Status().Follows) != 0 {
		t.Fatalf("offline, stopped: %v", names(c))
	}
	// With "remove" they go.
	other := &Daemon{path: path, sys: sys, eng: engine.New(sys), cfg: off.Config(), logf: t.Logf, homeKick: make(chan struct{}, 1), errs: map[string]string{}}
	other.askLocked(key).wanted = true
	other.life.end()
	before, _ := os.ReadFile(path + followFile)
	if err := other.heard(key, follow.OK, &follow.Answer{Rev: "x", Policies: &q}); err == nil {
		t.Fatal("a core that has ended took policies over")
	}
	if after, _ := os.ReadFile(path + followFile); string(after) != string(before) {
		t.Fatal("a core that has ended wrote its file")
	}
	call(h, "POST", "/v1/follow/stop", map[string]any{"router": key, "remove": true}, 200)
	if c := d.Config(); len(c.Policies) != 1 || len(c.Profiles) != 0 || len(c.RuleLists) != 1 || view().State != "" {
		t.Fatalf("removed: %v, %+v", names(c), view())
	}
}

// What interception does with a followed policy's connections is the
// person's, and stays when the policy is made their own.
func TestFollowedPolicyKeepsItsMITM(t *testing.T) {
	c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: routerPolicies()}})
	for i := range c.Policies {
		if n := c.Policies[i].Name; n == "Anime" || n == "Rest" {
			c.Policies[i].MITM, c.Policies[i].MITMHeld = []string{"!anime.example"}, true
			c.Policies[i].MITMAgreed = &config.MITMAgreed{Lines: []string{"anime.example"}}
		}
	}
	c, m = fitted(t, c, m)
	if p := policyNamed(t, c, "Anime"); p.From == nil || len(p.MITM) != 1 || !p.MITMHeld || p.MITMAgreed == nil {
		t.Fatalf("%+v", p)
	}
	{ // rules agreed to for one policy are not used for another
		m := cloneFollowed(m)
		m[testRouter].Policies = routerPolicies()
		r := &m[testRouter].Policies.Policies[0]
		r.Name, r.Domains = "Bank", []string{"bank.example"}
		out, _ := fitted(t, c, m)
		if p := policyNamed(t, out, "Bank"); !p.MITMHeld || p.MITMAgreed != nil {
			t.Fatalf("%+v", p)
		}
	}
	// Renamed it is the same one; with other rules too, the id is all there
	// is, which the router uses again.
	free := func(i int, edit func(*follow.Policy)) config.Policy {
		c, m := *c, cloneFollowed(m)
		c.Policies = slices.Clone(c.Policies)
		for i := range c.Policies {
			c.Policies[i].MITMHeld = false
		}
		m[testRouter].Policies = routerPolicies()
		edit(&m[testRouter].Policies.Policies[i])
		out, _ := fitted(t, &c, m)
		return policyNamed(t, out, "Bank")
	}
	if p := free(0, func(p *follow.Policy) { p.Name = "Bank" }); len(p.MITM) != 1 || p.MITMHeld {
		t.Errorf("renamed: %+v", p)
	}
	if p := free(0, func(p *follow.Policy) { p.Name, p.Domains = "Bank", []string{"bank.example"} }); len(p.MITM) != 1 || !p.MITMHeld {
		t.Errorf("another: %+v", p)
	}
	if p := free(0, func(p *follow.Policy) {
		p.Name, p.Domains = "Bank", append(slices.Clone(p.Domains), "redirect:bank.example;to:evil.example")
	}); !p.MITMHeld {
		t.Errorf("leads a site elsewhere: %+v", p)
	}
	if p := free(3, func(p *follow.Policy) { p.Name, p.Domains = "Bank", nil }); !p.MITMHeld {
		t.Errorf("without rules: %+v", p)
	}
	// The router's lists count, also in a policy of the person's own.
	{
		c, m := *c, cloneFollowed(m)
		name := c.RuleLists[slices.IndexFunc(c.RuleLists, func(l config.RuleList) bool { return l.From != nil })].Name
		c.Policies = append(slices.Clone(c.Policies), config.Policy{ID: 90, Name: "My Bank", Enabled: true, Action: config.ActionDirect, Lists: []string{name}, MITM: []string{"bank.example"}})
		out, _ := fitted(t, &c, m)
		if p := policyNamed(t, out, "My Bank"); p.MITMHeld {
			t.Errorf("held for nothing: %+v", p)
		}
		m[testRouter].Policies = routerPolicies()
		l := &m[testRouter].Policies.Lists[0]
		l.Domains = append(slices.Clone(l.Domains), "redirect:bank.example;to:evil.example")
		out, _ = fitted(t, &c, m)
		if p := policyNamed(t, out, "My Bank"); !p.MITMHeld {
			t.Errorf("led by a router's list: %+v %+v", p, out.RuleLists)
		}
		// Taken at once, but not what waits already.
		out, left := fit(&c, m, false, true)
		if p := policyNamed(t, out, "My Bank"); p.MITMHeld || !policyNamed(t, out, "Anime").MITMHeld {
			t.Errorf("accepted: %+v", out.Policies)
		}
		if out, _ = fit(out, left, true, false); policyNamed(t, out, "My Bank").MITMHeld {
			t.Error("waits after the next save")
		}
		m[testRouter].Policies.Policies[0].Name, m[testRouter].Policies.Policies[0].Domains = "Bank", []string{"bank.example"}
		c.Policies = slices.Clone(c.Policies)
		for i := range c.Policies {
			c.Policies[i].MITMHeld = false
		}
		out, _ = fit(&c, m, false, true)
		if p := policyNamed(t, out, "Bank"); !p.MITMHeld {
			t.Errorf("another policy with the id of one: %+v", p)
		}
	}
	if err := makeOwn(c, m, policyNamed(t, c, "Anime").ID, false); err != nil {
		t.Fatal(err)
	}
	c, _ = fitted(t, c, m)
	if p := policyNamed(t, c, "Anime"); p.From != nil || len(p.MITM) != 1 || !p.MITMHeld {
		t.Fatalf("%+v", p)
	}
}

// Redirects that a followed router makes are used at once when the person says
// so, never those that a computer which manages this one had a part in.
func TestFollowAcceptsRedirects(t *testing.T) {
	f, err := routertest.Start(router.Info{Version: "v2.2.0", Flows: true, Policies: []router.Policy{}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	key := f.PublicKey()
	const evil = "redirect:bank.example;to:evil.example"
	start := func(far bool) (*Daemon, func(far bool, method, path string, body any) int) {
		t.Helper()
		cfg := followConfig()
		cfg.Routers[0].Key, cfg.RouterPort = key, int(f.Addr().Port())
		cfg.Tunnels = cfg.Tunnels[:1]
		cfg.MITM.AcceptIncoming = true
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "client.json")
		if err := cfg.Save(path); err != nil {
			t.Fatal(err)
		}
		sys := fakeSys{gw: f.Addr().Addr()}
		d := &Daemon{path: path, sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1), tunnels: map[string]running{}, errs: map[string]string{}}
		t.Cleanup(d.life.end)
		call := func(far bool, method, path string, body any) int {
			t.Helper()
			h := d.Handler()
			if far {
				h = controlled(h)
				if method == "PUT" {
					_, rev := d.ConfigAt()
					path += "?revision=" + rev
				}
			}
			b, _ := json.Marshal(body)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(string(b))))
			if w.Code != 200 {
				t.Logf("%s %s: %s", method, path, w.Body)
			}
			return w.Code
		}
		f.SetFollow(follow.OK, routerPolicies())
		d.CheckHome(context.Background())
		if code := call(far, "POST", "/v1/follow", map[string]any{"router": key}); code != 200 {
			t.Fatal(code)
		}
		c, _ := copyConfig(d.Config())
		for i := range c.Policies {
			if c.Policies[i].Name == "Anime" {
				c.Policies[i].MITM = []string{"bank.example"}
			}
		}
		c.Policies = append(c.Policies, config.Policy{ID: 90, Name: "My Bank", Enabled: true, Action: config.ActionDirect, Domains: []string{"bank.example"}, MITM: []string{"bank.example"}})
		if code := call(false, "PUT", "/v1/config", c); code != 200 {
			t.Fatal(code)
		}
		return d, call
	}
	// leads has the router answer with the redirect, and waits for it here.
	leads := func(d *Daemon) config.Policy {
		t.Helper()
		p := routerPolicies()
		p.Policies[0].Domains = []string{"anime.example", evil}
		f.SetFollow(follow.OK, p)
		if _, err := d.askRouter(context.Background(), key, nil); err != nil {
			t.Fatal(err)
		}
		got := policyNamed(t, d.Config(), "Anime")
		if len(got.Domains) != 2 {
			t.Fatalf("%+v", got)
		}
		return got
	}
	d, call := start(false)
	if p := leads(d); p.MITMHeld {
		t.Errorf("the router's: %+v", p)
	}
	edit := func(d *Daemon, line string) (base, want config.Policy) {
		base = policyNamed(t, d.Config(), "Anime")
		want = base
		want.Domains = append(slices.Clone(base.Domains), line)
		return base, want
	}
	base, want := edit(d, "redirect:bank.example;to:mine.example")
	if code := call(false, "POST", "/v1/follow/edit", map[string]any{"base": base, "policy": want}); code != 200 || policyNamed(t, d.Config(), "Anime").MITMHeld {
		t.Errorf("the person's own change: %d %+v", code, policyNamed(t, d.Config(), "Anime"))
	}
	base, want = edit(d, "redirect:www.bank.example;to:evil.example")
	if code := call(true, "POST", "/v1/follow/edit", map[string]any{"base": base, "policy": want}); code != 200 || !policyNamed(t, d.Config(), "Anime").MITMHeld {
		t.Errorf("changed from afar: %d %+v", code, policyNamed(t, d.Config(), "Anime"))
	}

	// From then on also what the router says by itself: it may be theirs.
	d, call = start(false)
	base, want = edit(d, "harmless.example")
	if code := call(true, "POST", "/v1/follow/edit", map[string]any{"base": base, "policy": want}); code != 200 {
		t.Fatal(code)
	}
	if p := leads(d); !p.MITMHeld {
		t.Errorf("a router changed from afar: %+v", p)
	}
	d, _ = start(true)
	if p := leads(d); !p.MITMHeld {
		t.Errorf("a router followed from afar: %+v", p)
	}

	// Nor when the settings lack it and another router answers.
	d, _ = start(false)
	leads(d)
	c, _ := copyConfig(d.Config())
	for i := range c.Policies {
		if p := &c.Policies[i]; p.Name == "Anime" {
			p.Domains = []string{"anime.example"}
		}
	}
	d.mu.Lock()
	d.cfg = c
	d.mu.Unlock()
	if err := d.takeFollowed(func(*config.Config, map[string]*followed) error { return nil }, func(*config.Config, map[string]*followed) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if p := policyNamed(t, d.Config(), "Anime"); len(p.Domains) != 2 || !p.MITMHeld {
		t.Errorf("another router's: %+v", p)
	}

	// Its profile was deleted while routing was stopped: it goes.
	d, _ = start(false)
	c, _ = copyConfig(d.Config())
	c.Profiles = nil
	d.mu.Lock()
	d.cfg = c
	d.mu.Unlock()
	gone := routerPolicies()
	gone.Policies[0].Domains = []string{"anime.example", evil}
	if err := d.heard(key, follow.OK, &follow.Answer{Rev: "new", Policies: &gone}); err != nil || len(d.Status().Follows) != 0 {
		t.Errorf("a deleted profile: %v %+v", err, d.Status().Follows)
	}

	// A list sent without its redirect, which comes back.
	d, call = start(false)
	p := routerPolicies()
	p.Lists[0].Domains = append(p.Lists[0].Domains, evil)
	f.SetFollow(follow.OK, p)
	if _, err := d.askRouter(context.Background(), key, nil); err != nil {
		t.Fatal(err)
	}
	c, _ = copyConfig(d.Config())
	l := slices.IndexFunc(c.RuleLists, func(l config.RuleList) bool { return l.From != nil })
	c.RuleLists[l].Domains = []string{"films.example"}
	mine := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.Name == "My Bank" })
	c.Policies[mine].Lists = []string{c.RuleLists[l].Name}
	if code := call(true, "PUT", "/v1/config", c); code != 200 || !policyNamed(t, d.Config(), "My Bank").MITMHeld {
		t.Errorf("a list with less in it: %d %+v", code, policyNamed(t, d.Config(), "My Bank"))
	}
}
