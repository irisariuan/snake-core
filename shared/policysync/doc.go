// Package policysync makes the policies on a person's devices the same: the
// document that they share, what becomes of it when several devices changed
// something (Merge), and what a device does to keep up with it (Round). It is
// what SnakeKit's Sync folder (snake-app) does through iCloud, for every place
// where such a document can lie. Keys seals it as it is sealed in iCloud. How it
// gets there is up to others.
//
// Both must come to the same result: a change here belongs there too, and
// TestSameAsSwift and TestRoundsAsSwift compare them. Different on purpose:
// this reads no document from before exits, writes names (but those of
// extensions) in one Unicode form, has a fixed order where Swift takes that of
// a dictionary, adds English words to a name, takes no document that is not
// sealed, and makes no key by itself.
package policysync

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/match"
)

// Format is raised when an older app would misread the document; such an app
// leaves it alone. This package reads no document from before exits: 9 is
// where they came. A document that needs it has starsFormat or one of a later version of the rules.
const Format = 9

// mostCounted is the highest count: one more begins a new document.
const mostCounted = 1 << 53

const (
	directID = "direct"
	blockID  = "block"
)

var (
	// ErrNewer: a device with a newer app shares more than this one can read.
	ErrNewer = errors.New("another device runs a newer version of Snake")
	// ErrOlder: it is from before exits.
	ErrOlder = errors.New("another device runs an older version of Snake")
	// ErrUnreadable: something is not as the apps write it. Leaving out what
	// cannot be read could send traffic past a policy, so nothing is taken.
	ErrUnreadable = errors.New("what the devices share cannot be read")
)

// Tunnel is one as far as the devices need to know it that lack it.
type Tunnel struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// Sealed is something encrypted, with the id of the key that opens it.
type Sealed struct {
	Key  string `json:"key"`
	Data []byte `json:"data"`
}

// Doc is what the person's devices share: policies, folders, rule lists,
// extensions, profiles, exits and the encrypted DNS settings. Whether an
// extension may run is not in it: each device asks for that itself. A
// tunnel's keys are only in Vault, sealed and by the person's choice.
//
// Things have a name that every device understands: policies, profiles and
// exits their uid, folders, lists and extensions their name, routers their
// public key, and tunnels an id of this document that each device links to a
// tunnel of its own.
type Doc struct {
	Format int `json:"format"`
	// ID is made with it. In another one nothing that a device remembers
	// holds: what is not there was not deleted.
	ID string `json:"id,omitempty"`
	// Count goes up each time it is written: one with a lower number is an old
	// copy.
	Count int64 `json:"count,omitempty"`
	// Policies are in the order that decides.
	Policies   []Fields `json:"policies"`
	Profiles   []Fields `json:"profiles"`
	Folders    []Fields `json:"folders"`
	Lists      []Fields `json:"lists"`
	MITMLists  []Fields `json:"mitm_lists"`
	Extensions []Fields `json:"extensions"`
	Exits      []Fields `json:"exits"`
	// Global was what policies inherit before exits.
	Global Fields `json:"global"`
	// DNS are the encrypted DNS settings; nil: nothing is set.
	DNS Fields `json:"dns,omitempty"`
	// DefaultProfile is the uid of the last one chosen on a device. Each has
	// its own, and only a new one starts with this.
	DefaultProfile string            `json:"default_profile,omitempty"`
	Tunnels        map[string]Tunnel `json:"tunnels"`
	// Routers are the names of those named above, by key.
	Routers map[string]string `json:"routers"`
	// Vault has the tunnels themselves, where the person chose that.
	Vault *Sealed `json:"vault,omitempty"`
	// Elsewhere are the tunnels (their ids) that the devices of Apple save in
	// iCloud, in the document of the home device: a Link says which. They are
	// not in Vault, but the exits go on naming them.
	Elsewhere []string `json:"elsewhere,omitempty"`
	// Moved are other ids for things in it, by those that they had: a Link found
	// that both groups of devices have them. A device that knows such a thing by
	// the old id goes on with the new one. iCloud's document has none.
	Moved map[string]string `json:"moved,omitempty"`
	// History is what a Link goes by. Read as unchangeable.
	History *History `json:"history,omitempty"`
}

// A kind is one of the lists of a document.
type kind int

const (
	policies kind = iota
	profiles
	folders
	lists
	mitmLists
	extensions
	exits
	kinds
)

func (d *Doc) list(k kind) *[]Fields {
	return [kinds]*[]Fields{&d.Policies, &d.Profiles, &d.Folders, &d.Lists, &d.MITMLists, &d.Extensions, &d.Exits}[k]
}

// key is the field that names a thing of the kind.
func (k kind) key() string {
	if k == policies || k == profiles || k == exits {
		return "uid"
	}
	return "name"
}

// field is the one of a policy with the names of lists of the kind.
func (k kind) field() string {
	if k == mitmLists {
		return "mitm_lists"
	}
	return "lists"
}

// partNames are the parts of a document.
var partNames = []string{
	"format", "id", "count", "policies", "profiles", "folders", "lists", "mitm_lists", "extensions", "exits",
	"global", "dns", "default_profile", "tunnels", "routers", "vault", "elsewhere", "moved", "history",
}

// Read reads a document as it is stored, or says why it cannot be used here.
func Read(data []byte) (*Doc, error) {
	var parts map[string]json.RawMessage
	if json.Unmarshal(data, &parts) != nil {
		return nil, ErrUnreadable
	}
	var format int
	if json.Unmarshal(parts["format"], &format) != nil {
		return nil, ErrUnreadable
	}
	if format > namedListsFormat {
		return nil, ErrNewer
	}
	if format < Format {
		return nil, ErrOlder
	}
	// Go would take a part for one whose name differs only by case.
	for k := range parts {
		if slices.ContainsFunc(partNames, func(n string) bool { return k != n && strings.EqualFold(k, n) }) {
			return nil, ErrUnreadable
		}
	}
	// One without them would read as a word that all were deleted.
	for _, k := range []string{"policies", "profiles", "folders", "lists", "exits", "global", "tunnels", "routers"} {
		if p, ok := parts[k]; !ok || string(p) == "null" {
			return nil, ErrUnreadable
		}
	}
	var names struct {
		Tunnels map[string]struct{ Name, Type *string }
		Routers map[string]*string
		Vault   *struct{ Key, Data *string }
	}
	if json.Unmarshal(data, &names) != nil {
		return nil, ErrUnreadable
	}
	for _, t := range names.Tunnels {
		if t.Name == nil || t.Type == nil {
			return nil, ErrUnreadable
		}
	}
	if v := names.Vault; v != nil && (v.Key == nil || v.Data == nil) {
		return nil, ErrUnreadable
	}
	for _, n := range names.Routers {
		if n == nil {
			return nil, ErrUnreadable
		}
	}
	d := &Doc{}
	if json.Unmarshal(data, d) != nil {
		return nil, ErrUnreadable
	}
	if d.Count < 0 || d.Count > mostCounted {
		return nil, ErrUnreadable
	}
	for old, id := range d.Moved {
		if slices.ContainsFunc([]string{old, id}, func(x string) bool { return x == "" || x == directID || x == blockID }) {
			return nil, ErrUnreadable
		}
	}
	// These two are there without being in it.
	if slices.ContainsFunc(d.Exits, func(f Fields) bool { return f.text("uid") == directID || f.text("uid") == blockID }) {
		return nil, ErrUnreadable
	}
	for k := range kinds {
		list, seen := d.list(k), set{}
		for i, f := range *list {
			if trim(f.text(k.key())) == "" || k == profiles && trim(f.text("name")) == "" {
				return nil, ErrUnreadable
			}
			if k != extensions {
				f.spelled()
			}
			// Marks of a device are its own.
			delete(f, "only_here")
			delete(f, "rules_here")
			// What is empty says nothing.
			(*list)[i] = f.tidied()
		}
		*list = slices.DeleteFunc(*list, func(f Fields) bool { return !seen.insert(f.text(k.key())) })
	}
	return d.upgraded(), nil
}

// Data is the document as it is stored.
func (d *Doc) Data() ([]byte, error) { return json.Marshal(d) }

// MarshalJSON writes no list as null: Apple's apps read none.
func (d *Doc) MarshalJSON() ([]byte, error) {
	type plain Doc
	c := *d
	for k := range kinds {
		if l := c.list(k); *l == nil {
			*l = []Fields{}
		}
	}
	if c.Global == nil {
		c.Global = Fields{}
	}
	if c.Tunnels == nil {
		c.Tunnels = map[string]Tunnel{}
	}
	if c.Routers == nil {
		c.Routers = map[string]string{}
	}
	if c.Vault != nil && c.Vault.Data == nil {
		c.Vault = &Sealed{c.Vault.Key, []byte{}}
	}
	return json.Marshal((*plain)(&c))
}

// clone is a copy whose things can be changed, though not the values in them.
func (d *Doc) clone() *Doc {
	if d == nil {
		return &Doc{Format: Format}
	}
	c := *d
	for k := range kinds {
		l := slices.Clone(*c.list(k))
		for i := range l {
			l[i] = maps.Clone(l[i])
		}
		*c.list(k) = l
	}
	c.Global, c.DNS = maps.Clone(c.Global), maps.Clone(c.DNS)
	c.Tunnels, c.Routers, c.Moved = maps.Clone(c.Tunnels), maps.Clone(c.Routers), maps.Clone(c.Moved)
	c.Elsewhere = slices.Clone(c.Elsewhere)
	return &c
}

func keys(all []Fields, key string) []string {
	out := make([]string, 0, len(all))
	for _, f := range all {
		if f.has(key) {
			out = append(out, f.text(key))
		}
	}
	return out
}

func byKey(all []Fields, key string) map[string]Fields {
	out := make(map[string]Fields, len(all))
	for _, f := range all {
		if _, ok := out[f.text(key)]; !ok && f.has(key) {
			out[f.text(key)] = f
		}
	}
	return out
}

// find is the place of the first with the name, or -1.
func find(all []Fields, key, name string) int {
	return slices.IndexFunc(all, func(f Fields) bool { return f.has(key) && f.text(key) == name })
}

func (d *Doc) usedTunnels() set {
	s := setOf(d.Global.texts("tunnels"))
	for _, list := range [][]Fields{d.Policies, d.Folders, d.Exits} {
		for _, f := range list {
			for _, t := range f.texts("tunnels") {
				s[t] = true
			}
		}
	}
	return s
}

func (d *Doc) usedRouters() set {
	s := set{}
	for _, list := range [][]Fields{d.Policies, d.Exits} {
		for _, f := range list {
			for _, r := range f.routersNamed() {
				s[r] = true
			}
		}
	}
	for _, f := range d.Profiles {
		for _, r := range f.texts("routers") {
			s[r] = true
		}
	}
	return s
}

// routersNamed are the keys of the routers that a policy or an exit names.
func (f Fields) routersNamed() []string {
	places := f.fields("at_routers")
	out := sorted(places)
	add := func(f Fields, key string) {
		if f.has(key) {
			out = append(out, f.text(key))
		}
	}
	add(f, "via")
	add(f.fields("other_routers"), "via")
	for _, k := range sorted(places) {
		add(places.fields(k), "via")
	}
	add(f, "router")
	return out
}

// directExits are those by which traffic goes out as it is, at least at one
// place.
func (d *Doc) directExits() set {
	s := set{directID: true}
	for _, f := range d.Exits {
		if k := f.text("kind"); k == "direct" || k == "router" && !f.has("router_policy") {
			s[f.text("uid")] = true
		}
	}
	return s
}

// exitsNamed are the exits that a policy names: its own, and in profiles.
func (f Fields) exitsNamed() []string {
	var out []string
	if f.has("exit") {
		out = append(out, f.text("exit"))
	}
	in := f.fields("exits")
	for _, k := range sorted(in) {
		if in.has(k) {
			out = append(out, in.text(k))
		}
	}
	return out
}

// takesAll: the policy takes every destination of every app.
func (f Fields) takesAll() bool {
	if _, ok := f["enabled"]; !ok || len(f.texts("apps")) > 0 {
		return false
	}
	return f["all_traffic"] == true || !slices.ContainsFunc([]string{"domains", "asns", "cidrs", "lists"}, func(k string) bool { return hasEntries(f[k]) })
}

// running are the policies that are on where no router has its own profile.
func (d *Doc) running(home string) set {
	if i := find(d.Profiles, "uid", home); home != "" && i >= 0 {
		return setOf(d.Profiles[i].texts("policies"))
	}
	s := set{}
	for _, p := range d.Policies {
		if p["enabled"] == true {
			s[p.text("uid")] = true
		}
	}
	return s
}

// uses are the names of the kind (folders or lists) that each policy uses.
func (d *Doc) uses(k kind) map[string][]string {
	out := map[string][]string{}
	for _, p := range d.Policies {
		u := p.text("uid")
		if _, ok := out[u]; ok {
			continue
		}
		if k == folders {
			out[u] = keys([]Fields{p}, "folder")
		} else {
			out[u] = p.texts(k.field())
		}
	}
	return out
}

// renamed are the folders or lists with another name since base: the name is
// gone, and what used it uses a new one, or nothing did and the new one holds
// the same.
func (d *Doc) renamed(k kind, base *Doc) map[string]string {
	was, now := byKey(*base.list(k), "name"), byKey(*d.list(k), "name")
	lost := func(a, b map[string]Fields) []string {
		return filter(sorted(a), func(n string) bool { return b[n] == nil })
	}
	gone, fresh := lost(was, now), lost(now, was)
	out := map[string]string{}
	if len(gone) == 0 || len(fresh) == 0 {
		return out
	}
	before, after := base.uses(k), d.uses(k)
	for _, g := range gone {
		var users [][]string
		for uid, names := range before {
			if a, ok := after[uid]; ok && slices.Contains(names, g) {
				users = append(users, a)
			}
		}
		i := slices.IndexFunc(fresh, func(n string) bool {
			if len(users) == 0 {
				return was[g].without("name", "at").same(now[n].without("name", "at"))
			}
			return !slices.ContainsFunc(users, func(u []string) bool { return !slices.Contains(u, n) })
		})
		if i >= 0 {
			out[g] = fresh[i]
			fresh = slices.Delete(fresh, i, i+1)
		}
	}
	return out
}

// rename gives one another name, with all that names it. false: it is not
// there, or the name is taken.
func (d *Doc) rename(k kind, old, name string) bool {
	all := *d.list(k)
	i := find(all, "name", old)
	if i < 0 || find(all, "name", name) >= 0 {
		return false
	}
	all[i]["name"] = name
	for _, p := range d.Policies {
		if k == folders {
			if p.has("folder") && p.text("folder") == old {
				p["folder"] = name
			}
		} else {
			names := p.texts(k.field())
			for i := range names {
				if names[i] == old {
					names[i] = name
				}
			}
			p.put(k.field(), list(names))
			if k == lists {
				if rules := p.texts("domains"); len(rules) > 0 {
					p.put("domains", list(config.RenameInRules(rules, map[string]string{old: name})))
				}
			}
		}
	}
	if k == folders {
		for _, f := range d.Folders {
			if f.has("parent") && f.text("parent") == old {
				f["parent"] = name
			}
		}
	}
	return true
}

func extensionNames(d *Doc) map[string]string {
	out := map[string]string{}
	for _, n := range keys(d.Extensions, "name") {
		if k := match.ExtensionKey(n); out[k] == "" {
			out[k] = n
		}
	}
	return out
}

// Empty: nothing is in it that a device could take.
func (d *Doc) Empty() bool {
	for k := range kinds {
		if len(*d.list(k)) > 0 {
			return false
		}
	}
	return len(d.Global) == 0 && d.DNS == nil && d.Vault == nil
}
