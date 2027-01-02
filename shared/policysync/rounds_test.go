package policysync

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/match"
)

// A roundQuestion is one round of a made-up device, as testdata/swift/main.swift
// reads it. What the device remembers stays with who answers.
type roundQuestion struct {
	First       bool              `json:"first,omitempty"`
	Device      int               `json:"device"`
	Step        int               `json:"step"`
	Config      *config.Config    `json:"config"`
	Cloud       *Doc              `json:"cloud,omitempty"`
	Wished      []string          `json:"wished,omitempty"`
	Saved       []string          `json:"saved,omitempty"` // tunnels, where the person chose since
	Shares      map[string]Share  `json:"shares,omitempty"`
	OwnSwitches bool              `json:"own_switches,omitempty"`
	OwnDNS      bool              `json:"own_dns,omitempty"`
	Removing    []Item            `json:"removing,omitempty"`
	Taking      []Item            `json:"taking,omitempty"`
	Staying     []Item            `json:"staying,omitempty"`
	Vault       string            `json:"vault,omitempty"` // on or off: switched since the last round
	Key         string            `json:"key,omitempty"`
	Keys        []string          `json:"keys,omitempty"`  // that the device has
	Picks       map[string]string `json:"picks,omitempty"` // tunnels chosen for some of the document
	Keep        string            `json:"keep,omitempty"`  // what holds of the last round: pulled, done or nothing
}

type roundAnswer struct {
	Error   string           `json:"error,omitempty"`
	Config  *config.Config   `json:"config,omitempty"`
	Doc     *Doc             `json:"doc,omitempty"`
	Uploads bool             `json:"uploads"`
	Notices []Notice         `json:"notices"`
	Shares  map[string]Share `json:"shares"`
	Problem bool             `json:"problem"`
	Pulled  *keptState       `json:"pulled,omitempty"`
	Done    *keptState       `json:"done,omitempty"`
}

// keptState is State in the words that both have.
type keptState struct {
	Base  *Doc `json:"base,omitempty"`
	Local struct {
		Policies   []Fields `json:"policies"`
		Profiles   []Fields `json:"profiles"`
		Folders    []Fields `json:"folders"`
		Lists      []Fields `json:"lists"`
		MITM       []Fields `json:"mitm"`
		Extensions []Fields `json:"extensions"`
		Exits      []Fields `json:"exits"`
		DNS        Fields   `json:"dns"`
		Home       string   `json:"home"`
		Routers    []string `json:"routers"`
	} `json:"local"`
	Links  map[string]string   `json:"links"`
	Picked map[string]string   `json:"picked"`
	Vault  *keptVault          `json:"vault,omitempty"`
	Saved  []string            `json:"saved"`
	Device string              `json:"device"`
	Own    map[string][]string `json:"own"`
	Here   []Item              `json:"here"`
	Lent   map[string][]string `json:"lent"`
	Held   map[string]Held     `json:"held"`
}

type keptVault struct {
	Vault  string            `json:"vault"`
	Shared map[string]string `json:"shared"`
	Own    map[string]string `json:"own"`
	Last   *Sealed           `json:"last,omitempty"`
	Gone   []string          `json:"gone"`
	Seen   bool              `json:"seen"`
	Fresh  bool              `json:"fresh"`
	Sent   []*keptVault      `json:"sent"`
}

func keptVaultOf(v *VaultState) *keptVault {
	if v == nil {
		return nil
	}
	k := &keptVault{Vault: v.Vault, Shared: v.Shared, Own: v.Own, Last: v.Last, Gone: slices.Sorted(slices.Values(v.Gone)), Seen: v.Seen, Fresh: v.Fresh}
	if v.Sent != nil {
		k.Sent = []*keptVault{keptVaultOf(v.Sent)}
	}
	return k
}

func keptOf(s State) *keptState {
	k := &keptState{Base: s.Base, Links: s.Links, Picked: s.Picked, Vault: keptVaultOf(s.Vault), Saved: slices.Sorted(slices.Values(s.Saved)), Device: s.Device,
		Own: map[string][]string{}, Here: s.Here, Lent: s.Lent, Held: s.Held}
	for u, all := range s.Own {
		if len(all) > 0 {
			k.Own[u] = slices.Sorted(slices.Values(all))
		}
	}
	if l := s.Local; l != nil {
		k.Local.Policies, k.Local.Profiles, k.Local.Folders, k.Local.Lists = l.Policies, l.Profiles, l.Folders, l.Lists
		k.Local.MITM, k.Local.Extensions, k.Local.Exits, k.Local.DNS = l.MITMLists, l.Extensions, l.Exits, l.DNS
		k.Local.Home, k.Local.Routers = l.DefaultProfile, sorted(l.Routers)
	}
	return k
}

// openSafe seals nothing, and always the same way.
type openSafe []string

var errNoKey = errors.New("no key")

func (s openSafe) Open(v Sealed) ([]byte, error) {
	if !slices.Contains(s, v.Key) {
		return nil, errNoKey
	}
	return v.Data, nil
}

func (s openSafe) Seal(data []byte, key string) (Sealed, error) {
	if key == "" && len(s) > 0 {
		key = s[0]
	}
	if !slices.Contains(s, key) {
		return Sealed{}, errNoKey
	}
	return Sealed{Key: key, Data: inOneOrder(data)}, nil
}

func inOneOrder(data []byte) []byte {
	var m map[string]any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&m); err != nil {
		panic(err)
	}
	if g, ok := m["gone"].([]any); ok {
		slices.SortFunc(g, func(a, b any) int { return strings.Compare(a.(string), b.(string)) })
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(m); err != nil {
		panic(err)
	}
	return bytes.TrimSpace(b.Bytes())
}

// goDevices answers with this package.
type goDevices struct {
	states map[int]State
	last   map[int]*Result
}

// stored is what a device reads that kept s.
func stored(s State) State {
	data, err := json.Marshal(s)
	var out State
	if err == nil {
		err = json.Unmarshal(data, &out)
	}
	if err != nil {
		panic(err)
	}
	return out
}

func (g *goDevices) round(q roundQuestion) roundAnswer {
	if q.First || g.states == nil {
		g.states, g.last = map[int]State{}, map[int]*Result{}
	}
	if r := g.last[q.Device]; r != nil {
		switch q.Keep {
		case "pulled":
			g.states[q.Device] = stored(r.Pulled)
		case "done":
			g.states[q.Device] = stored(r.Done)
		}
	}
	s := g.states[q.Device]
	switch q.Vault {
	case "on":
		s.Vault = &VaultState{Fresh: true}
	case "off":
		s.Vault, s.Saved = nil, nil
	}
	if q.Saved != nil {
		s.Saved = q.Saved
	}
	if len(q.Picks) > 0 {
		s.Links, s.Picked = maps.Clone(s.Links), maps.Clone(s.Picked)
		if s.Links == nil {
			s.Links = map[string]string{}
		}
		if s.Picked == nil {
			s.Picked = map[string]string{}
		}
		maps.Copy(s.Links, q.Picks)
		maps.Copy(s.Picked, q.Picks)
	}
	g.states[q.Device] = s
	if len(q.Staying) > 0 {
		s.Here = slices.Concat(s.Here, q.Staying)
	}
	cloud := q.Cloud
	if cloud != nil {
		// As it is stored.
		data, err := cloud.Data()
		if err == nil {
			cloud, err = Read(data)
		}
		if err != nil {
			panic(err)
		}
	}
	before, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	defer func() {
		if after, _ := json.Marshal(s); !bytes.Equal(before, after) {
			panic("the round changed the state that it was given")
		}
	}()
	n := 0
	r, err := Round{
		Config: q.Config, State: s, Cloud: cloud, Wished: q.Wished, Shares: q.Shares, OwnSwitches: q.OwnSwitches, OwnDNS: q.OwnDNS,
		Removing: q.Removing, Taking: q.Taking, Key: q.Key, Safe: openSafe(q.Keys), History: true,
		NewID: func() string {
			n++
			return fmt.Sprintf("n%d-%d", q.Step, n)
		},
	}.Do()
	g.last[q.Device] = r
	if err != nil {
		return roundAnswer{Error: err.Error()}
	}
	return roundAnswer{Config: r.Config, Doc: r.Doc, Uploads: r.Uploads, Notices: r.Notices, Shares: r.Shares, Problem: r.VaultProblem != nil, Pulled: keptOf(r.Pulled), Done: keptOf(r.Done)}
}

// plain is the answer as text. Of an error only counts that there is one, and
// the order of exits says nothing.
func (a roundAnswer) plain(t *testing.T) string {
	t.Helper()
	if a.Error != "" {
		return "error"
	}
	c := clone(a.Config)
	slices.SortStableFunc(c.Exits, func(x, y config.Exit) int { return strings.Compare(x.UID, y.UID) })
	a.Config = c
	inOrder := func(all []Fields) []Fields {
		all = slices.Clone(all)
		slices.SortStableFunc(all, func(x, y Fields) int { return strings.Compare(x.text("uid"), y.text("uid")) })
		return all
	}
	doc := func(d *Doc) *Doc {
		if d != nil {
			e := *d
			e.Exits = inOrder(d.Exits)
			d = &e
		}
		return d
	}
	a.Doc = doc(a.Doc)
	for _, s := range []**keptState{&a.Pulled, &a.Done} {
		k := **s
		k.Base, k.Local.Exits = doc(k.Base), inOrder(k.Local.Exits)
		*s = &k
	}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	b, err = json.MarshalIndent(withoutEmpty(v), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// withoutEmpty leaves out lists, objects and texts with nothing in them, which
// the two write or not.
func withoutEmpty(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, y := range x {
			if y = withoutEmpty(y); y == nil {
				delete(x, k)
			} else {
				x[k] = y
			}
		}
		if len(x) == 0 {
			return nil
		}
	case []any:
		for i := range x {
			x[i] = withoutEmpty(x[i])
		}
		if len(x) == 0 {
			return nil
		}
	case string:
		if x == "" {
			return nil
		}
	}
	return v
}

// A world is a few devices of one person and what they share.
type world struct {
	dice
	step    int
	devices []*device
	cloud   *Doc
	old     []*Doc // copies that were there before
	refused map[string]int
	edits   map[string]int
}

type device struct {
	config      *config.Config
	ownSwitches bool
	ownDNS      bool
	keys        []string
	safe        Safe // in link_test
	vault       bool
	vaultWord   string
	wished      []string
	shares      map[string]Share
	removing    []Item
	taking      []Item
	staying     []Item
	picks       map[string]string
	keep        string
	state       State
}

func newWorld(source *rand.Rand) *world {
	w := &world{dice: dice{source}, refused: map[string]int{}, edits: map[string]int{}}
	for i := range 2 + w.IntN(2) {
		d := &device{config: &config.Config{Version: 1, UseExits: true, ProfileSwitches: true}, ownSwitches: w.is(25), ownDNS: w.is(10), keys: []string{"k1"}}
		if w.is(10) {
			d.keys = nil
		}
		d.config.Tunnels = []config.Tunnel{{ID: fmt.Sprintf("d%dt0", i), Name: "Office", Type: config.TypeWireGuard, Conf: w.of("a", "b"), Enabled: true}}
		for _, k := range w.some(routerKeys...) {
			d.config.Routers = append(d.config.Routers, config.Router{Key: k, Name: w.of("Attic", "Cellar")})
		}
		for range w.IntN(14) {
			w.edit(d)
		}
		w.devices = append(w.devices, d)
	}
	return w
}

var ruleLines = []string{
	"a.example", "b.example", "!c.example", "drop:d.example", "redirect:a.example;to:b.example", "app[tag=x]:e.example", "extension:sorter", "extension:guard;is:x",
	"if:f.example;", "then:route:g.example",
}

// hissLines are lines of version 2.
var hissLines = []string{"a.example # a note", "", "b.example -> drop", "!c.example", `extension("sorter") == "x" -> route`, "203.0.113.0/24"}

// Without MITM rules: in version 2.1 only the core knows whether they are the same as
// before, and the app asks it (Config.HoldAsked).
var hissHeads = []string{"@rules 2", "@rules 2.1"}

var openLines = []string{"x.example", "!y.example", "extension:z.example;run:sorter", "drop:a.example/ads", "*", "**", "drop:**/x"}
var appRules = []string{"[tag=x]:Safari", "Mail", "[route=false;tag=x]:Chrome", "[tag=y]:Notes"}

// tidyHiss takes out of the policies in version 2 what the core refuses there, as
// an editor does.
func tidyHiss(c *config.Config) {
	for i := range c.Policies {
		p := &c.Policies[i]
		if !config.IsHiss(p.Domains) {
			continue
		}
		if used, ok := config.UsedLists(p.Domains); ok {
			p.Lists, p.Apps, p.ExcludeApps, p.RulesHere = used, nil, nil, nil
		}
		p.ASNs, p.CIDRs, p.MITM, p.MITMLists, p.MITMAuto, p.Content, p.MITMHeld, p.MITMAgreed = nil, nil, nil, nil, false, nil, false, nil
		p.Apps = filter(p.Apps, covers)
		if h := p.RulesHere; h != nil {
			p.RulesHere = &config.RulesHere{Apps: filter(h.Apps, covers), ExcludeApps: h.ExcludeApps}
		}
	}
}

// some of the lines, in their order: some belong together.
func (r dice) lines(most int, all []string) []string {
	var out []string
	for _, l := range all {
		if len(out) < most && r.is(25) {
			out = append(out, l)
		}
	}
	return out
}

func pick[T any](r dice, all []T) *T {
	if len(all) == 0 {
		return nil
	}
	return &all[r.IntN(len(all))]
}

// edit does one thing that a person can do. What the core would refuse does not
// happen.
func (w *world) edit(d *device) {
	c := clone(d.config)
	was := *d
	kind := w.do(d, c)
	if kind == "" {
		return
	}
	tidyHiss(c)
	if err := c.Validate(); err != nil {
		w.refused[kind]++
		*d = was
		return
	}
	w.edits[kind]++
	d.config = c
}

func (w *world) do(d *device, c *config.Config) string {
	number := func() int { return w.step*1000 + w.IntN(1000) + 1 }
	yes := func(p int) *bool { b := w.is(p); return &b }
	exitIDs := func() []string {
		out := []string{directID, blockID}
		for _, e := range c.Exits {
			out = append(out, e.ID, e.ID)
		}
		return out
	}
	tunnels := func() (out []string) {
		for _, t := range c.Tunnels {
			out = append(out, t.ID)
		}
		return out
	}
	names := func(n int, at func(int) string) (out []string) {
		for i := range n {
			out = append(out, at(i))
		}
		return out
	}
	folder := func() string {
		return w.of(append(names(len(c.Folders), func(i int) string { return c.Folders[i].Name }), "")...)
	}
	switch w.IntN(47) {
	case 0, 1, 2:
		p := config.Policy{ID: number(), Name: w.of("Bank", "Video", "bank", "All"), Enabled: w.is(70), Exit: w.of(exitIDs()...), Folder: folder(), Domains: w.lines(3, ruleLines)}
		if w.is(20) {
			p.AllTraffic = true
		}
		c.Policies = slices.Insert(c.Policies, w.IntN(len(c.Policies)+1), p)
		for i := range c.Profiles {
			if w.is(50) {
				c.Profiles[i].Policies = append(c.Profiles[i].Policies, p.ID)
			}
		}
		return "new policy"
	case 3:
		if len(c.Policies) > 0 {
			i := w.IntN(len(c.Policies))
			c.Policies = slices.Delete(c.Policies, i, i+1)
			return "delete policy"
		}
	case 4:
		if len(c.Policies) > 1 {
			i, k := w.IntN(len(c.Policies)), w.IntN(len(c.Policies))
			c.Policies[i], c.Policies[k] = c.Policies[k], c.Policies[i]
			return "order"
		}
	case 5, 6, 7, 8, 9, 10, 11:
		p := pick(w.dice, c.Policies)
		if p == nil || p.From != nil {
			return ""
		}
		switch w.IntN(15) {
		case 0:
			p.Name = w.of("Bank", "Video", "All", "Mail")
		case 1:
			p.Enabled = !p.Enabled
		case 2, 3:
			p.Domains = w.lines(4, ruleLines)
			if w.is(40) {
				p.Domains = w.hiss(names(len(c.RuleLists), func(i int) string { return c.RuleLists[i].Name }))
			}
		case 4:
			p.Apps = w.lines(2, appRules)
		case 5:
			p.AllTraffic = !p.AllTraffic
		case 6:
			p.Folder = folder()
		case 7:
			p.Lists = w.some(names(len(c.RuleLists), func(i int) string { return c.RuleLists[i].Name })...)
		case 8:
			p.MITMLists = w.some(names(len(c.MITMLists), func(i int) string { return c.MITMLists[i].Name })...)
		case 9, 10:
			p.MITM = w.lines(3, openLines)
			if w.is(30) {
				p.MITM = append([]string{"@rules 2"}, w.some("a.example -> drop", "!b.example", "c.example", "* -> drop")...)
			}
		case 11, 12:
			p.Exit = w.of(exitIDs()...)
		case 13:
			p.CIDRs, p.ASNs = w.some("203.0.113.0/24", "198.51.100.0/24"), nil
			if w.is(50) {
				p.ASNs = []int{64500}
			}
		case 14:
			if p.MITMAuto = !p.MITMAuto; w.is(50) {
				p.Content = nil
				if w.is(60) {
					p.Content = []config.ContentRule{{Direction: "download", Where: "body", Pattern: w.of("x", "y"), Action: "block"}}
				}
			}
		}
		return "policy"
	case 12, 13, 14:
		e := config.Exit{ID: fmt.Sprintf("x%d", number()), Name: w.of("Fast", "fast", "Office", "Office 2", "Far"), Tunnels: w.few(2, tunnels()), KillSwitch: w.is(60)}
		if w.is(20) {
			e.Kind = w.of(config.ExitDirect, config.ExitBlock)
		} else if r := pick(w.dice, c.Routers); r != nil && w.is(30) {
			e.Kind, e.Router, e.RouterPolicy = config.ExitRouter, r.Key, w.of("", "A", "B")
		}
		c.Exits = append(c.Exits, e)
		return "new exit"
	case 15, 16, 17, 18:
		e := pick(w.dice, c.Exits)
		if e == nil {
			return ""
		}
		switch w.IntN(9) {
		case 0:
			e.Name = w.of("Fast", "Office", "Office 2", "Far")
		case 1, 2, 3, 4:
			e.Tunnels = w.few(3, tunnels())
			if w.is(50) {
				e.Missing = nil
			}
		case 5:
			e.KillSwitch = !e.KillSwitch
		case 6:
			e.Leak.BlockDoT, e.Leak.OwnDoT = yes(50), w.is(50)
		case 7:
			e.Selection, e.Country = w.of("", "speed", "latency"), w.of("", "JP")
		case 8:
			if r := pick(w.dice, c.Routers); r != nil {
				e.Kind, e.Router, e.Fallback = config.ExitRouter, r.Key, w.of("", "block")
			}
		}
		return "exit"
	case 19:
		if len(c.Exits) > 0 {
			i := w.IntN(len(c.Exits))
			c.Exits = slices.Delete(c.Exits, i, i+1)
			return "delete exit"
		}
	case 20:
		var on []int
		for _, p := range c.Policies {
			if w.is(60) {
				on = append(on, p.ID)
			}
		}
		c.Profiles = append(c.Profiles, config.Profile{ID: number(), Name: w.of("Home", "home", "Away", "Car"), Policies: on})
		return "new profile"
	case 21, 22:
		p := pick(w.dice, c.Profiles)
		if p == nil {
			return ""
		}
		switch w.IntN(9) {
		case 0:
			p.Name = w.of("Home", "Away", "Car")
		case 1, 6, 7, 8:
			// A router belongs to one profile.
			keys := w.some(names(len(c.Routers), func(i int) string { return c.Routers[i].Key })...)
			for k := range c.Profiles {
				c.Profiles[k].Routers = filter(c.Profiles[k].Routers, func(r string) bool { return !slices.Contains(keys, r) })
			}
			p.Routers = keys
		case 2:
			c.DefaultProfile = p.ID
		case 3:
			if q := pick(w.dice, c.Policies); q != nil {
				if i := slices.Index(p.Policies, q.ID); i >= 0 {
					p.Policies = slices.Delete(p.Policies, i, i+1)
				} else {
					p.Policies = append(p.Policies, q.ID)
				}
			}
		case 4, 5:
			if q := pick(w.dice, c.Policies); q != nil {
				if p.Exits == nil {
					p.Exits = map[int]string{}
				}
				if p.Exits[q.ID] = w.of(exitIDs()...); w.is(30) {
					delete(p.Exits, q.ID)
				}
			}
		}
		return "profile"
	case 23:
		if len(c.Profiles) > 0 && w.is(50) {
			i := w.IntN(len(c.Profiles))
			c.Profiles = slices.Delete(c.Profiles, i, i+1)
			return "delete profile"
		}
	case 24:
		c.Folders = append(c.Folders, config.Folder{Name: w.of(folderNames...), Parent: folder()})
		return "new folder"
	case 25:
		f := pick(w.dice, c.Folders)
		if f == nil {
			return ""
		}
		switch old := f.Name; w.IntN(4) {
		case 0:
			f.Off = !f.Off
		case 1:
			f.Parent = folder()
		case 2:
			at := w.IntN(4)
			f.At = &at
		case 3:
			f.Name = w.of("Other", "Mine", "Déjà vu")
			for i := range c.Policies {
				if c.Policies[i].Folder == old {
					c.Policies[i].Folder = f.Name
				}
			}
			for i := range c.Folders {
				if c.Folders[i].Parent == old {
					c.Folders[i].Parent = f.Name
				}
			}
		}
		return "folder"
	case 26:
		if len(c.Folders) > 0 {
			i := w.IntN(len(c.Folders))
			f := c.Folders[i]
			c.Folders = slices.Delete(c.Folders, i, i+1)
			for k := range c.Policies {
				if c.Policies[k].Folder == f.Name {
					c.Policies[k].Folder = f.Parent
				}
			}
			return "delete folder"
		}
	case 27, 28:
		n := w.of(listNames...)
		lines := append(w.lines(2, ruleLines[:5]), "l.example")
		if w.is(25) {
			lines = append([]string{w.of(hissHeads...)}, append(w.some("b.example -> drop", "!c.example"), "l.example")...)
			for k := range c.Policies {
				if p := &c.Policies[k]; !config.IsHiss(p.Domains) && p.From == nil {
					p.Lists = filter(p.Lists, func(l string) bool { return l != n })
				}
			}
		}
		if i := ruleList(c.RuleLists, n); i < 0 {
			c.RuleLists = append(c.RuleLists, config.RuleList{Name: n, Domains: lines})
		} else if w.is(70) {
			c.RuleLists[i].Domains, c.RuleLists[i].ASNs = lines, nil
			if w.is(20) {
				c.RuleLists[i].ASNs = []int{64501}
			}
		} else {
			c.RuleLists = slices.Delete(c.RuleLists, i, i+1)
			for k := range c.Policies {
				c.Policies[k].Lists = filter(c.Policies[k].Lists, func(l string) bool { return l != n })
				if config.IsNewer22(strings.Join(c.Policies[k].Domains, "\n")) {
					c.Policies[k].Domains = filter(c.Policies[k].Domains, func(l string) bool { return !strings.Contains(l, fmt.Sprintf("use list %q", n)) })
				}
			}
		}
		return "list"
	case 29, 30:
		n := w.of(listNames...)
		lines := append(w.lines(2, []string{"x.example", "!y.example", "drop:a.example/ads"}), "l.example")
		if i := mitmList(c.MITMLists, n); i < 0 {
			c.MITMLists = append(c.MITMLists, config.MITMList{Name: n, Lines: lines, Source: w.of("", "https://a.example/l")})
		} else if w.is(70) {
			c.MITMLists[i].Lines = lines
		} else {
			c.MITMLists = slices.Delete(c.MITMLists, i, i+1)
			for k := range c.Policies {
				c.Policies[k].MITMLists = filter(c.Policies[k].MITMLists, func(l string) bool { return l != n })
			}
		}
		return "mitm list"
	case 31:
		n := w.of("sorter", "Sorter", "guard")
		if i := slices.IndexFunc(c.Extensions, func(x config.Extension) bool { return match.ExtensionKey(x.Name) == match.ExtensionKey(n) }); i < 0 {
			c.Extensions = append(c.Extensions, config.Extension{Name: n, Code: w.of("1", "2", "3")})
		} else if w.is(70) {
			c.Extensions[i].Name, c.Extensions[i].Code = n, w.of("1", "2", "3")
		} else {
			c.Extensions = slices.Delete(c.Extensions, i, i+1)
		}
		return "extension"
	case 32:
		switch w.IntN(4) {
		case 0:
			c.BlockDoT = w.of("", "always", "never", "policy")
		case 1:
			c.BlockDoH = w.of("", "always", "never")
		case 2:
			if c.DoHCanary = nil; w.is(60) {
				c.DoHCanary = yes(50)
			}
		case 3:
			if c.DNSLists = (config.DNSLists{}); w.is(60) {
				c.DNSLists.DoHDomains = append(w.some("a.example", "b.example"), "dns.example")
			}
		}
		return "dns"
	case 33:
		c.MITM.On, c.MITM.AcceptIncoming = w.is(70), w.is(40)
		for i := range c.Policies {
			if w.is(50) {
				useMITM(&c.Policies[i])
			}
		}
		return "mitm"
	case 34:
		c.Tunnels = append(c.Tunnels, config.Tunnel{ID: fmt.Sprintf("t%d", number()), Name: w.of("Office", "Fast", "Far"), Type: w.of(config.TypeWireGuard, config.TypeWireGuard, config.TypeSnakey), Conf: w.of("a", "b", "c"), Enabled: true})
		return "new tunnel"
	case 35, 36:
		t := pick(w.dice, c.Tunnels)
		if t == nil {
			return ""
		}
		switch w.IntN(5) {
		case 0:
			t.Name = w.of("Office", "Fast", "Far", "Near")
		case 1:
			t.Conf = w.of("a", "b", "c")
		case 2:
			t.Enabled = !t.Enabled
		default:
			w.deleteTunnel(d, c, *t)
			return "delete tunnel"
		}
		return "tunnel"
	case 37:
		if i := slices.IndexFunc(c.Routers, func(r config.Router) bool { return w.is(40) }); i >= 0 && w.is(40) {
			w.forget(c, c.Routers[i].Key)
			return "delete router"
		}
		k := w.of(routerKeys...)
		if _, ok := c.SavedRouter(k); !ok {
			c.Routers = append(c.Routers, config.Router{Key: k, Name: w.of("Attic", "Cellar")})
			return "new router"
		}
	case 38, 39:
		return w.keepHere(d, c)
	case 40:
		p := pick(w.dice, c.Policies)
		if p == nil || p.From != nil {
			return ""
		}
		p.RulesHere = &config.RulesHere{Domains: w.some(rulesOf(p.Domains)...), CIDRs: w.some(p.CIDRs...), Apps: w.some(p.Apps...), MITM: w.some(p.MITM...)}
		return "rules here"
	case 41:
		return w.use(d, c)
	case 42:
		return w.follow(c, number)
	case 43:
		if p := pick(w.dice, c.Profiles); p != nil {
			c.ProfilePick = p.ID
			return "pick"
		}
	case 45:
		// A profile for this device alone takes the router of another.
		for i := range c.Profiles {
			if rs := c.Profiles[i].Routers; len(rs) > 0 && len(c.Profiles) < 5 && w.is(50) {
				c.Profiles[i].Routers = nil
				c.Profiles = append(c.Profiles, config.Profile{ID: number(), Name: fmt.Sprint("Mine ", len(c.Profiles)), OnlyHere: true, Routers: rs})
				return "take router"
			}
		}
	case 44:
		if l := pick(w.dice, c.MITMLists); l != nil {
			// A new version came from its address, or was turned down.
			if l.Offer(append(w.lines(2, []string{"x.example", "!y.example", "drop:a.example/ads"}), "l.example")); l.Waiting != nil && w.is(40) {
				l.Skipped, l.Waiting = l.Waiting.Mark, nil
			}
			return "offer"
		}
	}
	return ""
}

// forget does what the apps do when the person forgets a router
// (takeFromExits in mac/Sources/SnakeKit/Exits.swift).
func (w *world) forget(c *config.Config, key string) {
	uses := func(id string) bool {
		return slices.ContainsFunc(c.Policies, func(p config.Policy) bool { return p.Exit == id }) ||
			slices.ContainsFunc(c.Profiles, func(p config.Profile) bool { return slices.Contains(slices.Collect(maps.Values(p.Exits)), id) })
	}
	for _, e := range slices.Clone(c.Exits) {
		if e.Kind != config.ExitRouter || e.Router != key {
			continue
		}
		i := slices.IndexFunc(c.Exits, func(x config.Exit) bool { return x.ID == e.ID })
		otherwise := e.KillSwitch || e.Fallback == config.FallbackBlock
		strict := otherwise || len(e.Missing) > 0
		if (len(e.Tunnels) > 0 || slices.ContainsFunc(e.Missing, func(m config.Missing) bool { return m.Kind == config.MissingTunnel })) && uses(e.ID) {
			e.Kind, e.Router, e.RouterPolicy, e.RouterTunnel, e.Fallback = "", "", "", "", ""
			e.Missing = slices.DeleteFunc(slices.Clone(e.Missing), func(m config.Missing) bool { return m.Kind == config.MissingRouter })
			e.KillSwitch = otherwise || strict && len(e.Missing) == 0
			c.Exits[i] = e
			continue
		}
		instead := directID
		if strict {
			instead = blockID
		}
		c.Exits = slices.Delete(c.Exits, i, i+1)
		for k := range c.Policies {
			if c.Policies[k].Exit == e.ID {
				c.Policies[k].Exit = instead
			}
		}
		for k := range c.Profiles {
			for id, x := range c.Profiles[k].Exits {
				if x == e.ID {
					c.Profiles[k].Exits[id] = instead
				}
			}
		}
	}
	c.Routers = slices.DeleteFunc(c.Routers, func(r config.Router) bool { return r.Key == key })
	for k := range c.Profiles {
		c.Profiles[k].Routers = filter(c.Profiles[k].Routers, func(r string) bool { return r != key })
	}
	// What it brought becomes the person's own, or goes.
	for k := range c.Policies {
		if p := &c.Policies[k]; p.From != nil && p.From.Router == key {
			p.From = nil
			if p.Via == key {
				p.Action, p.Via, p.ViaFallback, p.AtRouters = "", "", "", nil
			}
		}
	}
	for k := range c.RuleLists {
		if l := &c.RuleLists[k]; l.From != nil && l.From.Router == key {
			l.From = nil
		}
	}
	for k := range c.Extensions {
		if x := &c.Extensions[k]; x.From != nil && x.From.Router == key {
			x.From = nil
		}
	}
	for k := range c.Folders {
		if f := &c.Folders[k]; f.From != nil && f.From.Router == key {
			f.From = nil
		}
	}
	for k := range c.Profiles {
		if p := &c.Profiles[k]; p.From != nil && p.From.Router == key {
			p.From = nil
		}
	}
}

// follow has a profile with what a router's policies are, or no more
// (daemon/follow.go).
func (w *world) follow(c *config.Config, number func() int) string {
	r := pick(w.dice, c.Routers)
	if r == nil {
		return ""
	}
	from := &config.Origin{Router: r.Key}
	is := func(o *config.Origin) bool { return o != nil && o.Router == r.Key }
	gone := map[int]bool{}
	for _, p := range c.Policies {
		if is(p.From) {
			gone[p.ID] = true
		}
	}
	c.Policies = slices.DeleteFunc(c.Policies, func(p config.Policy) bool { return is(p.From) })
	c.RuleLists = slices.DeleteFunc(c.RuleLists, func(l config.RuleList) bool { return is(l.From) })
	c.Extensions = slices.DeleteFunc(c.Extensions, func(x config.Extension) bool { return is(x.From) })
	c.Folders = slices.DeleteFunc(c.Folders, func(f config.Folder) bool { return is(f.From) })
	c.Profiles = slices.DeleteFunc(c.Profiles, func(p config.Profile) bool { return is(p.From) })
	for i := range c.Profiles {
		c.Profiles[i].Policies = withoutIDs(c.Profiles[i].Policies, gone)
	}
	if len(gone) > 0 && w.is(40) {
		return "follow no more"
	}
	name := w.of("Fun", "Attic")
	c.Folders = append(c.Folders, config.Folder{Name: name, From: from})
	// What is new here gets a name that is free.
	free := func(name string, has func(string) bool) string {
		for has(strings.ToLower(name)) {
			name += "-2"
		}
		return name
	}
	prof := config.Profile{ID: number(), Name: free(w.of("Router", "Home"), func(n string) bool {
		return slices.ContainsFunc(c.Profiles, func(p config.Profile) bool { return strings.ToLower(p.Name) == n })
	}), From: from}
	list := free(w.of("Ads", "Theirs"), func(n string) bool {
		return slices.ContainsFunc(c.RuleLists, func(l config.RuleList) bool { return strings.ToLower(l.Name) == n })
	})
	script := free(w.of("sorter", "theirs"), func(n string) bool {
		return slices.ContainsFunc(c.Extensions, func(x config.Extension) bool { return strings.ToLower(x.Name) == n })
	})
	if w.is(50) {
		c.RuleLists = append(c.RuleLists, config.RuleList{Name: list, Domains: []string{"r.example"}, From: &config.Origin{Router: r.Key, Name: list}})
	}
	if w.is(50) {
		c.Extensions = append(c.Extensions, config.Extension{Name: script, Code: "r", From: &config.Origin{Router: r.Key, Name: script}})
	}
	for i := range 1 + w.IntN(2) {
		p := config.Policy{
			ID: number(), Name: w.of("Theirs", "Bank"), Folder: name, Action: config.ActionVia, Via: r.Key, ViaFallback: config.FallbackBlock, Domains: []string{"r.example", "extension:" + script},
			From: &config.Origin{Router: r.Key, ID: i + 1},
		}
		if ruleList(c.RuleLists, list) >= 0 {
			p.Lists = []string{list}
		}
		if l := pick(w.dice, c.MITMLists); l != nil && w.is(50) {
			p.MITMLists = []string{l.Name}
		}
		c.Policies = slices.Insert(c.Policies, w.IntN(len(c.Policies)+1), p)
		prof.Policies = append(prof.Policies, p.ID)
		for k := range c.Profiles {
			if w.is(30) {
				c.Profiles[k].Policies = append(slices.Clone(c.Profiles[k].Policies), p.ID)
			}
		}
	}
	if p, e := pick(w.dice, c.Policies), pick(w.dice, c.Exits); p.From == nil && e != nil {
		prof.Policies, prof.Exits = append(prof.Policies, p.ID), map[int]string{p.ID: e.ID}
	}
	c.Profiles = append(c.Profiles, prof)
	if w.is(20) {
		c.DefaultProfile = prof.ID
	}
	return "follow"
}

// deleteTunnel does as the apps do (PolicySync.delete): exits that others use
// it in say that it is missing.
func (w *world) deleteTunnel(d *device, c *config.Config, t config.Tunnel) {
	c.Tunnels = slices.DeleteFunc(c.Tunnels, func(o config.Tunnel) bool { return o.ID == t.ID })
	there := byKey(d.state.Base.clone().Exits, "uid")
	for i := range c.Exits {
		e := &c.Exits[i]
		if !slices.Contains(e.Tunnels, t.ID) {
			continue
		}
		e.Tunnels = filter(e.Tunnels, func(id string) bool { return id != t.ID })
		m := elsewhere
		for _, ref := range sorted(d.state.Links) {
			if d.state.Links[ref] == t.ID && slices.Contains(there[e.UID].texts("tunnels"), ref) {
				m = config.Missing{Kind: config.MissingTunnel, ID: ref, Name: t.Name, Type: t.Type}
				break
			}
		}
		if !slices.Contains(e.Missing, m) {
			e.Missing = append(e.Missing, m)
		}
	}
}

// use puts a tunnel of the device in the place of one that it lacks
// (PolicySync.use).
func (w *world) use(d *device, c *config.Config) string {
	t := pick(w.dice, c.Tunnels)
	for i := range c.Exits {
		e := &c.Exits[i]
		for _, m := range e.Missing {
			if t == nil || m.Kind != config.MissingTunnel || m.Type == elsewhere.Type || !w.is(60) {
				continue
			}
			if d.picks = maps.Clone(d.picks); d.picks == nil {
				d.picks = map[string]string{}
			}
			d.picks[m.ID] = t.ID
			for k := range c.Exits {
				x := &c.Exits[k]
				n := len(x.Missing)
				if x.Missing = slices.DeleteFunc(slices.Clone(x.Missing), func(o config.Missing) bool { return o == m }); len(x.Missing) < n && !slices.Contains(x.Tunnels, t.ID) {
					x.Tunnels = append(x.Tunnels, t.ID)
				}
			}
			return "use"
		}
	}
	return ""
}

// keepHere marks something as only this device's, or no more.
func (w *world) keepHere(d *device, c *config.Config) string {
	var mark *bool
	var i Item
	switch k := []kind{policies, profiles, folders, lists, mitmLists, extensions, exits}[w.IntN(int(kinds))]; k {
	case policies:
		if p := pick(w.dice, c.Policies); p != nil && p.From == nil {
			mark, i = &p.OnlyHere, item(k, p.UID)
		}
	case profiles:
		if p := pick(w.dice, c.Profiles); p != nil {
			mark, i = &p.OnlyHere, item(k, p.UID)
		}
	case folders:
		if f := pick(w.dice, c.Folders); f != nil {
			mark, i = &f.OnlyHere, item(k, f.Name)
		}
	case lists:
		if l := pick(w.dice, c.RuleLists); l != nil {
			mark, i = &l.OnlyHere, item(k, l.Name)
		}
	case mitmLists:
		if l := pick(w.dice, c.MITMLists); l != nil {
			mark, i = &l.OnlyHere, item(k, l.Name)
		}
	case extensions:
		if x := pick(w.dice, c.Extensions); x != nil {
			mark, i = &x.OnlyHere, item(k, match.ExtensionKey(x.Name))
		}
	case exits:
		if e := pick(w.dice, c.Exits); e != nil {
			mark, i = &e.OnlyHere, item(k, e.UID)
		}
	}
	if mark == nil {
		return ""
	}
	all := []Item{i}
	marks := func(on bool) { *mark = on }
	if i.kind() == folders {
		// With all that is in it.
		marks = func(on bool) {
			for k := range c.Folders {
				if isIn(c, c.Folders[k].Name, i.Name) {
					c.Folders[k].OnlyHere = on
				}
			}
			for k := range c.Policies {
				if isIn(c, c.Policies[k].Folder, i.Name) {
					c.Policies[k].OnlyHere = on
				}
			}
		}
		for _, f := range c.Folders {
			if f.Name != i.Name && isIn(c, f.Name, i.Name) {
				all = append(all, item(folders, f.Name))
			}
		}
		for _, p := range c.Policies {
			if p.UID != "" && isIn(c, p.Folder, i.Name) {
				all = append(all, item(policies, p.UID))
			}
		}
	}
	for _, i := range all {
		d.removing, d.staying, d.taking = without(d.removing, i), without(d.staying, i), without(d.taking, i)
	}
	there := only(all, func(i Item) bool { return d.state.Local.at(i) != nil })
	switch {
	case !*mark:
		marks(true)
		if w.is(50) && !d.usedThere(i) {
			d.removing = append(d.removing, all...)
		} else {
			d.staying = append(d.staying, there...)
		}
	case w.is(50) && len(there) > 0:
		d.taking = append(d.taking, there...)
	default:
		marks(false)
	}
	return "keep here"
}

func only(all []Item, keep func(Item) bool) (out []Item) {
	for _, i := range all {
		if keep(i) {
			out = append(out, i)
		}
	}
	return out
}

// usedThere: a policy of the others needs it, so the apps do not take it from
// them.
func (d *device) usedThere(i Item) bool {
	if d.state.Local == nil {
		return false
	}
	return slices.ContainsFunc(d.state.Local.Policies, func(p Fields) bool {
		switch i.kind() {
		case exits:
			return slices.Contains(p.exitsNamed(), i.Name)
		case lists:
			return slices.Contains(p.texts("lists"), i.Name)
		case mitmLists:
			return slices.Contains(p.texts("mitm_lists"), i.Name)
		case extensions:
			return asks(i.Name).any(p.texts("domains"), p.texts("mitm"))
		}
		return false
	})
}

func without(all []Item, i Item) []Item {
	return slices.DeleteFunc(slices.Clone(all), func(o Item) bool { return o == i })
}

// next is the next round of any device.
func (w *world) next() (int, roundQuestion) {
	n := w.IntN(len(w.devices))
	d := w.devices[n]
	w.step++
	for range w.IntN(5) {
		w.edit(d)
	}
	if w.is(5) {
		d.ownSwitches = !d.ownSwitches
	}
	if w.is(3) {
		d.ownDNS = !d.ownDNS
	}
	d.vaultWord = ""
	if d.vault && d.state.Vault != nil && d.state.Vault.Seen && !d.state.Vault.Fresh && w.cloud != nil && w.cloud.Vault.isRemoved() {
		// Another device took them out, which ends it here too.
		d.vault, d.vaultWord, d.wished = false, "off", nil
	} else if w.is(12) {
		if d.vault, d.vaultWord, d.wished = !d.vault, "off", nil; d.vault {
			d.vaultWord = "on"
		} else if w.is(30) && w.cloud != nil && w.cloud.Vault != nil {
			c := *w.cloud
			c.Vault = removed()
			c.Count++
			w.cloud = &c
		}
	}
	saved := setOf(d.state.Saved, d.wished)
	if d.vaultWord != "" {
		saved = set{}
	}
	if t := pick(w.dice, d.config.Tunnels); t != nil && d.vault && w.is(40) {
		// Save it for all devices, or no more.
		d.wished = filter(d.wished, func(id string) bool { return id != t.ID })
		if !saved[t.ID] || w.is(30) {
			d.wished = append(d.wished, t.ID)
			saved[t.ID] = true
		} else {
			delete(saved, t.ID)
		}
	}
	if e := pick(w.dice, d.config.Exits); e != nil && e.UID != "" && w.is(20) {
		d.shares = maps.Clone(d.shares)
		if d.shares == nil {
			d.shares = map[string]Share{}
		}
		d.shares[e.UID] = Share(w.of(string(ShareSaved), string(ShareNone), string(ShareAll)))
	}
	switch {
	case w.is(2):
		w.cloud = nil
	case w.is(3) && len(w.old) > 0:
		w.cloud = *pick(w.dice, w.old)
	case w.is(2):
		d.keys = map[bool][]string{true: {"k1"}, false: nil}[len(d.keys) == 0]
	}
	if w.cloud != nil && w.is(10) {
		// Written by an app that knows no history.
		c := *w.cloud
		c.History = nil
		w.cloud = &c
	}
	key := ""
	if w.cloud != nil {
		key = "k1"
	}
	return n, roundQuestion{
		First: w.step == 1, Device: n, Step: w.step, Config: d.config, Cloud: w.cloud, Wished: d.wished, Saved: sorted(saved), Shares: d.shares, OwnSwitches: d.ownSwitches, OwnDNS: d.ownDNS,
		Removing: d.removing, Taking: d.taking, Staying: d.staying, Vault: d.vaultWord, Key: key, Keys: d.keys, Picks: d.picks, Keep: d.keep,
	}
}

// took goes on from the answer: mostly all of it arrives.
func (w *world) took(n int, r *Result, s State) error {
	d := w.devices[n]
	d.keep, d.state, d.picks = "", s, nil
	if r == nil {
		return nil
	}
	if w.is(4) {
		// Not even saved here.
		return nil
	}
	c := clone(r.Config)
	if err := c.Validate(); err != nil {
		return err
	}
	d.config = c
	arrived := !w.is(8)
	if r.Uploads && (arrived || w.is(50)) {
		if w.cloud != nil {
			w.old = append(w.old, w.cloud)
		}
		w.cloud = r.Doc
	}
	if !arrived {
		d.keep, d.state, d.shares = "pulled", r.Pulled, r.Shares
		return nil
	}
	d.keep, d.state, d.shares = "done", r.Done, nil
	d.removing, d.taking, d.staying = nil, nil, nil
	if r.VaultProblem == nil {
		d.wished = nil
	}
	return nil
}

// showRound writes a round down for a person to look at, where SNAKE_SWIFT_SHOW
// says.
func showRound(q roundQuestion, got, want string) {
	f := os.Getenv("SNAKE_SWIFT_SHOW")
	if f == "" {
		return
	}
	asked, _ := json.MarshalIndent(q, "", " ")
	for name, text := range map[string]string{"asked": string(asked), "got": got, "want": want} {
		_ = os.WriteFile(f+"."+name, []byte(text), 0o600)
	}
}

// TestRoundsAsSwift has made-up devices sync with each other and does each
// round as SnakeKit does it. Without SnakeKit it goes by the answers that this
// gave when they were last kept, and only looks in the others at whether the
// core takes the settings. The variables are those of TestSameAsSwift; a case
// is a round.
func TestRoundsAsSwift(t *testing.T) {
	const kept = "testdata/rounds.jsonl.gz"
	type pair struct {
		Q roundQuestion `json:"q"`
		A roundAnswer   `json:"a"`
	}
	program := os.Getenv("SNAKE_SWIFT_MERGE")
	cases, _ := strconv.Atoi(os.Getenv("SNAKE_SWIFT_CASES"))
	cases = max(cases, 400)
	seed, _ := strconv.ParseUint(os.Getenv("SNAKE_SWIFT_SEED"), 10, 64)
	const workers, rounds = 4, 25
	if program == "" {
		g, n, newer := &goDevices{}, 0, [2]int{}
		for p := range readKept[pair](t, kept) {
			got := g.round(p.Q)
			if a, b := got.plain(t), p.A.plain(t); a != b {
				t.Fatalf("round %d is not as SnakeKit does it:\n%s", n, difference(a, b))
			} else {
				for i, format := range []int{oneTextFormat, namedListsFormat} {
					if strings.Contains(b, fmt.Sprintf(`"format": %d`, format)) {
						newer[i]++
					}
				}
			}
			n++
		}
		if n < 100 {
			t.Fatalf("only %d rounds", n)
		}
		if newer[0] < 10 || newer[1] < 10 {
			t.Fatalf("only %d rounds with rules in version 2.1 and 2.2", newer)
		}
	}
	keep := make([][]pair, workers)
	for n := range workers {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			ask := func(roundQuestion) *roundAnswer { return nil }
			if program != "" {
				ask = askSwift(t, program)
			}
			refused, edits := map[string]int{}, map[string]int{}
			failed := 0
			for i := range cases / workers / rounds {
				s := seed + uint64(i*workers+n)
				t.Run(fmt.Sprint(s), func(t *testing.T) {
					w, g := newWorld(rand.New(rand.NewPCG(s, 11))), &goDevices{}
					for range rounds {
						k, q := w.next()
						want := ask(q)
						asked, err := json.Marshal(q)
						if err != nil {
							t.Fatal(err)
						}
						got := g.round(q)
						if again, _ := json.Marshal(q); !bytes.Equal(asked, again) {
							t.Fatalf("round %d changed what it was given", q.Step)
						}
						if want != nil {
							if a, b := got.plain(t), want.plain(t); a != b {
								showRound(q, a, b)
								t.Fatalf("round %d (%s, %s):\n%s", q.Step, got.Error, want.Error, difference(a, b))
							}
							if i < 3 && q.Step <= 16 {
								keep[n] = append(keep[n], pair{q, *want})
							}
						}
						if err := w.took(k, g.last[k], g.states[k]); err != nil {
							showRound(q, got.plain(t), "")
							t.Fatalf("round %d: the core refuses what it made: %v", q.Step, err)
						}
					}
					for k, v := range w.refused {
						refused[k] += v
					}
					for k, v := range w.edits {
						edits[k] += v
					}
				})
				if t.Failed() {
					if failed++; failed == 3 {
						return
					}
				}
			}
			t.Logf("edits %v, refused %v", edits, refused)
		})
	}
	if program != "" && os.Getenv("SNAKE_SWIFT_KEEP") != "" {
		t.Cleanup(func() {
			if !t.Failed() {
				writeKept(t, kept, slices.Concat(keep...))
			}
		})
	}
}

func askSwift(t *testing.T, program string) func(roundQuestion) *roundAnswer {
	cmd := exec.Command(program)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		_ = cmd.Wait()
	})
	lines := bufio.NewReaderSize(out, 1<<20)
	return func(q roundQuestion) *roundAnswer {
		b, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := in.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		line, err := lines.ReadBytes('\n')
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		var a roundAnswer
		if err := json.Unmarshal(line, &a); err != nil {
			t.Fatal(err)
		}
		return &a
	}
}
