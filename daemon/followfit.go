package daemon

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/follow"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

// What a followed router's policies are on this device. They are made again
// from the router's last answer each time a configuration is saved (fit), so
// no app, also one that does not know of it, changes them by accident.
//
//	router's policy             on this device, away from the router
//	its tunnels, by name        the device's own tunnels of those names, or
//	                            those the person chose for them
//	none of them is here        through the router, when the device has a
//	                            tunnel to it, else refused
//	for all of its devices'     all traffic
//	traffic
//
// On the router's own network the router does its work itself. A tunnel
// that this device lacks never makes traffic go out directly: the kill
// switch is on then.

// Choices for a tunnel of the router (followed.Tunnels) that are no tunnel
// of the device. A tunnel's id has no slash.
const (
	followVia   = "/via"   // through the router
	followBlock = "/block" // refused
)

// followed is what the device keeps of a router it follows. It is not
// changed once others can see it: a change is made in a clone.
type followed struct {
	Profile     int    `json:"profile"` // the profile's id; 0: not made yet
	ProfileName string `json:"profile_name,omitempty"`
	// Folder is the name of the folder of the policies.
	Folder string `json:"folder,omitempty"`
	// IDs are the ids here of the router's policies, by theirs, and On
	// whether they were on at the router.
	IDs map[int]int  `json:"ids,omitempty"`
	On  map[int]bool `json:"on,omitempty"`
	// Known are the names and rules (nameMark, rulesMark) that each had
	// lately, the last ones last: an app that does not know Policy.From
	// drops it.
	Known map[int][]string `json:"known,omitempty"`
	// Lists are the names here of the router's rule lists, by theirs, and
	// KnownLists the rules they had, as Known.
	Lists      map[string]string   `json:"lists,omitempty"`
	KnownLists map[string][]string `json:"known_lists,omitempty"`
	// Extensions are the names here of the extensions that the router's rules
	// name, by theirs (match.ExtensionKey).
	Extensions map[string]string `json:"extensions,omitempty"`
	// KnownExtensions are the marks (codeMark) of the code they had, as Known.
	KnownExtensions map[string][]string `json:"known_extensions,omitempty"`
	// Tunnels are what the person chose for the router's tunnels, by their
	// ids: a tunnel of the device, followVia or followBlock.
	Tunnels map[string]string `json:"tunnels,omitempty"`

	// Own are the policies that the person made their own here, instead of
	// the router's, by the router's ids: these are left out until they are
	// brought back. With the names and rules they had lately (routerMarks),
	// as the router gives the id of a policy it has no more to a new one.
	Own map[int][]string `json:"own,omitempty"`
	// Mine are the ids here of the policies made so.
	Mine []int `json:"mine,omitempty"`

	Rev      string          `json:"rev,omitempty"` // of Policies
	Policies follow.Policies `json:"policies"`
	// Scripts: Policies were kept by a version that knows of extensions.
	// Else the router is asked for them again.
	Scripts bool `json:"scripts,omitempty"`
	// State is the router's last word (follow.OK, Waiting or Refused), and
	// Problem why its last policies are not used here.
	State   string    `json:"state"`
	Problem string    `json:"problem,omitempty"`
	Checked time.Time `json:"checked,omitzero"`
	Changed time.Time `json:"changed,omitzero"`
	// Far: a computer that manages this one had it follow the router, or
	// changed its policies, so what it says may be theirs: no
	// config.MITM.AcceptIncoming for it, until it is followed anew.
	Far bool `json:"far,omitempty"`
}

// clone copies what fit and the callers change; the router's policies are
// only ever replaced.
func (f *followed) clone() *followed {
	c := *f
	c.IDs, c.On, c.Known = maps.Clone(f.IDs), maps.Clone(f.On), maps.Clone(f.Known)
	c.Lists, c.KnownLists, c.Tunnels = maps.Clone(f.Lists), maps.Clone(f.KnownLists), maps.Clone(f.Tunnels)
	c.Own, c.Mine = maps.Clone(f.Own), slices.Clone(f.Mine)
	c.Extensions, c.KnownExtensions = maps.Clone(f.Extensions), maps.Clone(f.KnownExtensions)
	return &c
}

// routerMarks tell a policy of the router from another of the same id.
func routerMarks(p follow.Policy) []string {
	marks := []string{nameMark(p.Name)}
	if len(p.Domains)+len(p.ASNs)+len(p.CIDRs)+len(p.Lists) > 0 {
		return append(marks, rulesMark(p.Domains, p.ASNs, p.CIDRs, p.Lists))
	}
	return append(marks, fmt.Sprintf("way %v %q", p.Whole, p.Tunnels))
}

// heardOwn goes on with Own after the router sent its policies.
func (f *followed) heardOwn() {
	for _, p := range f.Policies.Policies {
		known, marks := f.Own[p.ID], routerMarks(p)
		if known == nil {
			continue
		}
		if slices.ContainsFunc(marks, func(m string) bool { return slices.Contains(known, m) }) {
			f.Own[p.ID] = remember(known, marks...)
		} else {
			delete(f.Own, p.ID)
		}
	}
}

// shown are the router's policies that are to be here, with their lists and
// extensions.
func (f *followed) shown() follow.Policies {
	out := f.Policies
	if len(f.Own) == 0 {
		return out
	}
	own := func(p follow.Policy) bool { return f.Own[p.ID] != nil }
	uses := func(l follow.List) func(follow.Policy) bool {
		return func(p follow.Policy) bool { return slices.Contains(p.Lists, l.Name) }
	}
	out.Policies = slices.DeleteFunc(slices.Clone(out.Policies), own)
	out.Lists = slices.DeleteFunc(slices.Clone(out.Lists), func(l follow.List) bool {
		return slices.ContainsFunc(f.Policies.Policies, uses(l)) && !slices.ContainsFunc(out.Policies, uses(l))
	})
	asked := scriptsOf(out.Policies)
	out.Extensions = slices.DeleteFunc(slices.Clone(out.Extensions), func(x follow.Extension) bool {
		return !slices.ContainsFunc(asked, func(n string) bool { return match.ExtensionKey(n) == match.ExtensionKey(x.Name) })
	})
	return out
}

// scriptsOf are the extensions that the policies' rules name.
func scriptsOf(all []follow.Policy) []string {
	var names []string
	for _, p := range all {
		for _, n := range config.ExtensionsIn(p.Domains) {
			if !slices.ContainsFunc(names, func(had string) bool { return match.ExtensionKey(had) == match.ExtensionKey(n) }) {
				names = append(names, n)
			}
		}
	}
	return names
}

func cloneFollowed(m map[string]*followed) map[string]*followed {
	out := make(map[string]*followed, len(m))
	for k, f := range m {
		out[k] = f.clone()
	}
	return out
}

func nameMark(name string) string { return "name " + strings.TrimSpace(name) }

// rulesMark stands for rules.
func rulesMark(domains []string, asns []int, cidrs, lists []string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%q %d %q %q", domains, asns, cidrs, lists)
	return "rules " + hex.EncodeToString(h.Sum(nil)[:16])
}

// remember adds marks to the last ones known.
func remember(known []string, marks ...string) []string {
	known = slices.Clone(known)
	for _, m := range marks {
		known = append(slices.DeleteFunc(known, func(k string) bool { return k == m }), m)
	}
	return known[max(0, len(known)-8):]
}

// found is what of a configuration is a router's, by its own ids.
type found struct {
	policies map[int]int     // the router's id -> the id here
	profile  int             // 0: not there
	folder   string          // its folder's name (findFolders); "": not there
	off      map[int]bool    // ids here of policies that another folder has off
	lists    map[string]bool // the router's names, of those that are at their names in followed.Lists
	scripts  map[string]bool // the same of followed.Extensions
	kept     map[string]bool // match.ExtensionKey of the names here of the other routers' extensions
	gone     map[int]bool    // ids here of policies that the router has no more, from an old copy
}

// find looks for the router's policies, profile and lists in cfg, which is
// as an app sent it. The marks tell. An app that does not know them drops
// them all: then what was made of a policy tells it, by its number and its
// name or its rules. One that has the number only is the person's: an app
// gave it to a new policy. f, a copy, learns the names that an app gave to its
// extensions.
func (f *followed) find(cfg *config.Config, key string) found {
	out := found{policies: map[int]int{}, lists: map[string]bool{}, scripts: map[string]bool{}, gone: map[int]bool{}}
	marked := slices.ContainsFunc(cfg.Policies, func(p config.Policy) bool { return p.From != nil && p.From.Router == key })
	byID := map[int]int{}
	for i, p := range cfg.Policies {
		byID[p.ID] = i
	}
	for rid, id := range f.IDs {
		i, ok := byID[id]
		if !ok {
			continue
		}
		p := cfg.Policies[i]
		_, placed := p.AtRouters[key]
		if marked && p.From != nil && *p.From == (config.Origin{Router: key, ID: rid}) ||
			!marked && (slices.Contains(f.Known[rid], nameMark(p.Name)) ||
				placed && slices.Contains(f.Known[rid], rulesMark(p.Domains, p.ASNs, p.CIDRs, p.Lists))) {
			out.policies[rid] = id
		}
	}
	for _, p := range cfg.Policies {
		if p.From != nil && p.From.Router == key && f.Profile != 0 {
			// One in Own is from before it was made the person's: it is theirs.
			if _, has := f.IDs[p.From.ID]; !has && f.Own[p.From.ID] == nil {
				out.gone[p.ID] = true
			}
		}
	}
	if p, ok := cfg.Profile(f.Profile); ok && f.Profile != 0 {
		mine := p.From != nil && p.From.Router == key || strings.TrimSpace(p.Name) == f.ProfileName
		for _, id := range out.policies {
			mine = mine || p.Has(id)
		}
		if mine {
			out.profile = p.ID
		}
	}
	for theirs, here := range f.Lists {
		if l, ok := cfg.List(here); ok {
			out.lists[theirs] = l.From != nil && l.From.Router == key && l.From.Name == theirs || slices.Contains(f.KnownLists[theirs], listMark(l))
		}
	}
	marked = false
	for _, e := range cfg.Extensions {
		if e.From == nil || e.From.Router != key {
			continue
		}
		marked = true
		// Under another name when the person has one of its name now, as the
		// apps do it when that came from another device.
		if theirs := match.ExtensionKey(e.From.Name); f.Extensions[theirs] != "" && !out.scripts[theirs] {
			out.scripts[theirs], f.Extensions[theirs] = true, e.Name
		}
	}
	for theirs, here := range f.Extensions {
		if i := extensionAt(cfg, here); i >= 0 && !marked {
			out.scripts[theirs] = slices.Contains(f.KnownExtensions[theirs], codeMark(cfg.Extensions[i].Code))
		}
	}
	return out
}

// findAll finds what is of each of the followed routers.
func findAll(cfg *config.Config, states map[string]*followed) map[string]found {
	all := map[string]found{}
	for key, f := range states {
		all[key] = f.find(cfg, key)
	}
	for k, x := range all {
		x.kept = map[string]bool{}
		for o, f := range states {
			for n, h := range f.Extensions {
				if o != k && len(f.KnownExtensions[n]) > 0 {
					x.kept[match.ExtensionKey(h)] = true
				}
			}
		}
		all[k] = x
	}
	findFolders(cfg, all, states)
	return all
}

// findFolders finds the routers' folders in cfg, each of them for one router:
// the marked one, else (an app does not know the mark, or it is from before
// there was such a folder) the one its policies are in, when all of them are
// and nothing else is, else the one of the name it had. One of that name
// without any of the policies may be the person's: it is taken only when that
// makes no difference to them.
func findFolders(cfg *config.Config, all map[string]found, states map[string]*followed) {
	keys, taken := slices.Sorted(maps.Keys(all)), map[string]bool{}
	for _, x := range cfg.Folders {
		if x.From == nil {
			continue
		}
		if at, ok := all[x.From.Router]; ok && at.folder == "" && !taken[x.Name] {
			at.folder, taken[x.Name] = x.Name, true
			all[x.From.Router] = at
		}
	}
	for _, how := range []func(key string, x config.Folder) bool{
		func(key string, x config.Folder) bool { return all[key].holds(cfg, x.Name) },
		func(key string, x config.Folder) bool {
			theirs := all[key].ids()
			return x.Name == states[key].Folder && (len(theirs) == 0 || !x.Off && reflect.ValueOf(x.Settings).IsZero() ||
				slices.ContainsFunc(cfg.Policies, func(p config.Policy) bool { return p.Folder == x.Name && theirs[p.ID] }))
		},
	} {
		for _, key := range keys {
			at := all[key]
			for _, x := range cfg.Folders {
				if at.folder == "" && !taken[x.Name] && how(key, x) {
					at.folder, taken[x.Name] = x.Name, true
				}
			}
			all[key] = at
		}
	}
	// They come into that folder. One that is off with the folder it is in
	// now stays off.
	for _, key := range keys {
		at := all[key]
		at.off = map[int]bool{}
		theirs := at.ids()
		for _, p := range cfg.Policies {
			at.off[p.ID] = theirs[p.ID] && p.Folder != at.folder && offWithin(cfg, p.Folder, at.folder)
		}
		all[key] = at
	}
}

// ids are the ids here of the router's policies, also of those it has no
// more.
func (x found) ids() map[int]bool {
	out := maps.Clone(x.gone)
	for _, id := range x.policies {
		out[id] = true
	}
	return out
}

// holds tells whether the folder has all of the policies and nothing else.
func (x found) holds(cfg *config.Config, folder string) bool {
	theirs := x.ids()
	return len(theirs) > 0 &&
		!slices.ContainsFunc(cfg.Policies, func(p config.Policy) bool { return (p.Folder == folder) != theirs[p.ID] }) &&
		!slices.ContainsFunc(cfg.Folders, func(x config.Folder) bool { return x.Parent == folder })
}

// offWithin tells whether the folder name is off, or one that it is in, up
// to the folder end.
func offWithin(cfg *config.Config, name, end string) bool {
	for range cfg.Folders {
		i := slices.IndexFunc(cfg.Folders, func(x config.Folder) bool { return x.Name == name })
		if i < 0 || name == end {
			return false
		}
		if cfg.Folders[i].Off {
			return true
		}
		name = cfg.Folders[i].Parent
	}
	return false
}

func listMark(l config.RuleList) string {
	return rulesMark(l.Domains, l.ASNs, l.CIDRs, nil)
}

// fit returns cfg with the policies of the followed routers as they are to
// be, and what is followed after that: no longer a router whose profile the
// person deleted (its policies go too), nor one that is not saved any more
// (they stay, as the person's own). cfg and states are not changed.
//
// current: cfg was made from the configuration as it is. Without that, one
// that has neither the profile nor any of its policies is an old copy, from
// before there were any, and they come back.
//
// accept: a redirect: rule that is new does not have interception rules wait
// (config.MITM.AcceptIncoming). Only for what a router said by itself: what
// comes back into settings that someone sent may be new because they left it
// out (Daemon.heard).
func fit(cfg *config.Config, states map[string]*followed, current, accept bool) (*config.Config, map[string]*followed) {
	out, states := fitAll(cfg, states, current, accept)
	for i := range out.Policies {
		p := &out.Policies[i]
		k := slices.IndexFunc(cfg.Policies, func(w config.Policy) bool { return w.ID == p.ID })
		if k < 0 || p.From != nil {
			continue
		}
		if cfg.Policies[k].From != nil {
			p.JoinTab() // the router carried out the MITM rules in its text
		} else if accept {
			continue
		}
		// Or it has put other ones in a list that an own policy uses.
		out.HoldTab(p, cfg, cfg.Policies[k])
	}
	// After that: of a policy that waits already, what goes on is not kept any more.
	if !accept {
		out.HoldRedirects(cfg, func(p config.Policy) config.Policy {
			if i := slices.IndexFunc(cfg.Policies, func(w config.Policy) bool { return w.ID == p.ID }); i >= 0 {
				return cfg.Policies[i]
			}
			return config.Policy{}
		})
	}
	return out, states
}

func fitAll(cfg *config.Config, states map[string]*followed, current, accept bool) (*config.Config, map[string]*followed) {
	out := *cfg
	out.Policies, out.Profiles, out.RuleLists = slices.Clone(cfg.Policies), slices.Clone(cfg.Profiles), slices.Clone(cfg.RuleLists)
	out.Folders, out.Extensions = slices.Clone(cfg.Folders), slices.Clone(cfg.Extensions)
	out.MITMLists = slices.Clone(cfg.MITMLists)
	for i := range out.Extensions {
		out.Extensions[i].From = nil
	}
	for i := range out.Folders {
		out.Folders[i].From = nil
	}
	for i := range out.Policies {
		out.Policies[i].From = nil
	}
	for i := range out.RuleLists {
		out.RuleLists[i].From = nil
	}
	for i := range out.Profiles {
		out.Profiles[i].From = nil
		out.Profiles[i].Policies = slices.Clone(out.Profiles[i].Policies)
	}
	states = cloneFollowed(states)
	if len(states) == 0 {
		return &out, states
	}
	// All is looked for before anything is made.
	all, next := findAll(cfg, states), newIDs{1, 1}
	for _, p := range cfg.Policies {
		next.policy = max(next.policy, p.ID+1)
	}
	for _, p := range cfg.Profiles {
		next.profile = max(next.profile, p.ID+1)
	}
	for _, f := range states {
		next.profile = max(next.profile, f.Profile+1)
		for _, id := range f.IDs {
			next.policy = max(next.policy, id+1)
		}
	}
	if !out.ProfileSwitches {
		// Validate would take all that are off by their own switch, as the
		// followed ones are, out of the profiles: do it for the others.
		off := map[int]bool{}
		for _, p := range out.Policies {
			off[p.ID] = !p.Enabled
		}
		for _, x := range all {
			for _, id := range x.policies {
				delete(off, id)
			}
		}
		for i := range out.Profiles {
			out.Profiles[i].Policies = slices.DeleteFunc(out.Profiles[i].Policies, func(id int) bool { return off[id] })
		}
		out.ProfileSwitches = true
	}
	for _, key := range slices.Sorted(maps.Keys(states)) {
		f := states[key]
		saved, ok := out.SavedRouter(key)
		x := all[key]
		if _, there := cfg.Profile(f.Profile); f.Profile != 0 && !there && (current || len(x.policies) > 0 || len(f.IDs) == 0) {
			f.remove(&out, key, x)
			delete(states, key)
			continue
		}
		if !ok {
			f.leave(&out, key, x, &next)
			delete(states, key)
			continue
		}
		f.put(&out, saved, x, &next)
	}

	return &out, states
}

// newIDs are the next free ids. Those of what is followed are not free also
// when an old copy does not have them.
type newIDs struct{ policy, profile int }

// remove takes the router's policies, lists and profile out of cfg.
func (f *followed) remove(cfg *config.Config, key string, x found) {
	if prof, ok := cfg.Profile(x.profile); ok {
		// Those made the person's own (makeOwn) were on by this profile, not
		// by their own switch: now they are.
		for i := range cfg.Policies {
			if p := &cfg.Policies[i]; slices.Contains(f.Mine, p.ID) && prof.Has(p.ID) {
				p.Enabled = true
			}
		}
		cfg.Profiles = slices.DeleteFunc(cfg.Profiles, func(p config.Profile) bool { return p.ID == x.profile })
	}
	f.Policies = follow.Policies{}
	f.putPolicies(cfg, config.Router{Key: key}, x, nil)
	if x.folder != "" {
		emptyFolder(cfg, x.folder)
		cfg.Folders = slices.DeleteFunc(cfg.Folders, func(f config.Folder) bool { return f.Name == x.folder })
	}
	f.dropLists(cfg, x)
	f.dropExtensions(cfg, x)
}

// leave makes the policies the person's own when the router is not saved any
// more: what went through it is refused, never sent out directly.
func (f *followed) leave(cfg *config.Config, key string, x found, next *newIDs) {
	f.put(cfg, config.Router{Key: key}, x, next) // without a tunnel to it
	for i := range cfg.Policies {
		if p := &cfg.Policies[i]; p.From != nil && p.From.Router == key {
			p.From, p.AtRouters = nil, nil // which is new, see policy
		}
	}
	for i := range cfg.Folders {
		if x := &cfg.Folders[i]; x.From != nil && x.From.Router == key {
			x.From = nil
		}
	}
	for i := range cfg.Profiles {
		if p := &cfg.Profiles[i]; p.From != nil && p.From.Router == key {
			p.From = nil
		}
	}
	for i := range cfg.RuleLists {
		if l := &cfg.RuleLists[i]; l.From != nil && l.From.Router == key {
			l.From = nil
		}
	}
	for i := range cfg.Extensions {
		if e := &cfg.Extensions[i]; e.From != nil && e.From.Router == key {
			e.From = nil
		}
	}
}

// put puts the router's policies, lists and profile in cfg.
func (f *followed) put(cfg *config.Config, saved config.Router, x found, next *newIDs) {
	f.Mine = slices.DeleteFunc(f.Mine, func(id int) bool {
		return !slices.ContainsFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == id })
	})
	f.putLists(cfg, saved, x)
	f.putExtensions(cfg, saved, x)
	before, had := f.On, f.IDs
	old, members := f.putPolicies(cfg, saved, x, next)
	f.dropLists(cfg, x)
	f.dropExtensions(cfg, x)
	prof, ok := cfg.Profile(x.profile)
	if !ok {
		cfg.Profiles = append(cfg.Profiles, config.Profile{ID: next.profile, Name: freeLabel(routerName(saved), func(n string) bool {
			return slices.ContainsFunc(cfg.Profiles, func(x config.Profile) bool { return strings.EqualFold(strings.TrimSpace(x.Name), n) })
		})})
		prof = &cfg.Profiles[len(cfg.Profiles)-1]
		next.profile++
	}
	f.Profile, f.ProfileName = prof.ID, strings.TrimSpace(prof.Name)
	prof.From = &config.Origin{Router: saved.Key}
	// The others stay where they are, so that nothing has changed when
	// nothing did.
	gone := func(id int) bool { return old[id] && !slices.Contains(members, id) }
	prof.Policies = slices.DeleteFunc(prof.Policies, gone)
	for _, id := range members {
		if !slices.Contains(prof.Policies, id) {
			prof.Policies = append(prof.Policies, id)
		}
	}
	// The profiles made beside it take what the router added or switched: the
	// person may have switched the rest in one of them alone.
	for i := range cfg.Profiles {
		p := &cfg.Profiles[i]
		if p.Beside != prof.ID {
			continue
		}
		for rp, id := range f.IDs {
			if had[rp] == id && before[rp] == f.On[rp] {
				continue
			}
			p.Policies = slices.DeleteFunc(p.Policies, func(x int) bool { return x == id })
			if slices.Contains(members, id) {
				p.Policies = append(p.Policies, id)
			}
		}
		slices.Sort(p.Policies)
	}
}

func routerName(r config.Router) string { return cmp.Or(strings.TrimSpace(r.Name), "Router") }

// putPolicies puts the router's policies in cfg. old are the ids of those
// that were there, members of those that are on in the profile.
func (f *followed) putPolicies(cfg *config.Config, saved config.Router, x found, next *newIDs) (old map[int]bool, members []int) {
	prof, _ := cfg.Profile(x.profile)
	old = x.ids()
	var slots []int // where they are now, in the list's order
	at := map[int]int{}
	for i, p := range cfg.Policies {
		if at[p.ID] = i; old[p.ID] {
			slots = append(slots, i)
		}
	}
	f.Folder = ""
	if next != nil && (x.folder != "" || len(f.shown().Policies) > 0) {
		f.Folder = putFolder(cfg, saved, x, old)
	}
	for i := range cfg.Profiles {
		cfg.Profiles[i].Policies = slices.DeleteFunc(cfg.Profiles[i].Policies, func(id int) bool { return x.off[id] })
	}

	var made []config.Policy
	ids, on, known := map[int]int{}, map[int]bool{}, map[int][]string{}
	for _, rp := range f.shown().Policies {
		p := f.policy(cfg, saved, rp)
		id, had := x.policies[rp.ID]
		if had {
			// The switch, the place in the list and what interception does
			// are the person's.
			now := cfg.Policies[at[id]]
			p.ID, p.Enabled, p.Folder, p.UID = id, now.Enabled && !x.off[id], f.Folder, now.UID
			// The router uses an id again: another policy's list waits.
			was := f.Known[rp.ID]
			ruled := len(p.Domains)+len(p.ASNs)+len(p.CIDRs)+len(p.Lists) > 0
			same := slices.Contains(was, nameMark(p.Name)) || ruled && slices.Contains(was, rulesMark(p.Domains, p.ASNs, p.CIDRs, p.Lists))
			p.MITM, p.Content, p.MITMLists, p.MITMAuto = now.MITM, now.Content, now.MITMLists, now.MITMAuto
			p.MITMHeld = now.MITMHeld || now.HasMITM() && !same
			if same {
				p.MITMAgreed = now.MITMAgreed
			}
		} else {
			p.ID, p.Folder = next.policy, f.Folder
			next.policy++
		}
		runs := rp.Enabled && !x.off[id]
		if had && prof != nil && f.On[rp.ID] == rp.Enabled {
			runs = prof.Has(id)
		}
		if runs {
			members = append(members, p.ID)
		}
		made = append(made, p)
		ids[rp.ID], on[rp.ID] = p.ID, rp.Enabled
		known[rp.ID] = remember(f.Known[rp.ID], nameMark(p.Name), rulesMark(p.Domains, p.ASNs, p.CIDRs, p.Lists))
	}
	f.IDs, f.On, f.Known = ids, on, known

	// They take the places they have, in the router's order; new ones come
	// behind the last of them. The person's own stay where they are: which
	// policy comes first decides.
	var list []config.Policy
	n := 0
	for i, p := range cfg.Policies {
		if !slices.Contains(slots, i) {
			list = append(list, p)
			continue
		}
		if n < len(made) {
			list = append(list, made[n])
			n++
		}
		if i == slots[len(slots)-1] {
			list = append(list, made[n:]...)
			n = len(made)
		}
	}
	cfg.Policies = append(list, made[n:]...)
	return old, members
}

// putFolder makes the folder of the router's policies, or takes the one
// found, and gives its name. old are the ids of its policies.
func putFolder(cfg *config.Config, saved config.Router, x found, old map[int]bool) string {
	name := x.folder
	if name == "" {
		name = freeFolder(cfg, routerName(saved))
		cfg.Folders = append(cfg.Folders, config.Folder{Name: name})
	}
	for i := range cfg.Policies {
		if p := &cfg.Policies[i]; old[p.ID] {
			p.Folder = name
		}
	}
	emptyFolder(cfg, name, slices.Collect(maps.Keys(old))...)
	i := slices.IndexFunc(cfg.Folders, func(x config.Folder) bool { return x.Name == name })
	cfg.Folders[i].From, cfg.Folders[i].Settings = &config.Origin{Router: saved.Key}, config.Settings{}
	return name
}

// emptyFolder puts what is in the folder, but for the policies of these ids,
// where the folder itself is. When the folder is off or has settings, that is
// into a new folder that is like it: nothing gets switched on or loses its
// kill switch.
func emptyFolder(cfg *config.Config, name string, but ...int) {
	i := slices.IndexFunc(cfg.Folders, func(x config.Folder) bool { return x.Name == name })
	if i < 0 {
		return
	}
	like := cfg.Folders[i]
	if !slices.ContainsFunc(cfg.Folders, func(x config.Folder) bool { return x.Name == like.Parent && x.Name != name }) {
		like.Parent = ""
	}
	moves := func(p config.Policy) bool { return p.Folder == name && !slices.Contains(but, p.ID) }
	if !slices.ContainsFunc(cfg.Policies, moves) && !slices.ContainsFunc(cfg.Folders, func(x config.Folder) bool { return x.Parent == name }) {
		return
	}
	to := like.Parent
	if like.Off || !reflect.ValueOf(like.Settings).IsZero() {
		to = freeFolder(cfg, name)
		like.Name, like.From, like.At = to, nil, nil
	}
	for i := range cfg.Policies {
		if moves(cfg.Policies[i]) {
			cfg.Policies[i].Folder = to
		}
	}
	for i := range cfg.Folders {
		if x := &cfg.Folders[i]; x.Parent == name {
			x.Parent = to
		}
	}
	if like.Name == to {
		cfg.Folders = append(cfg.Folders, like)
	}
}

// freeFolder is a name for a new folder.
func freeFolder(cfg *config.Config, name string) string {
	return freeLabel(name, func(n string) bool {
		return slices.ContainsFunc(cfg.Folders, func(x config.Folder) bool { return x.Name == n }) ||
			slices.ContainsFunc(cfg.Policies, func(x config.Policy) bool { return x.Folder == n })
	})
}

// freeLabel is name, with a number when it is taken.
func freeLabel(name string, taken func(string) bool) string {
	name = strings.TrimSpace(name)
	try := name
	for n := 2; taken(try); n++ {
		try = fmt.Sprintf("%s %d", name, n)
	}
	return try
}

// makeOwn makes the followed policy of that id the person's own, which no
// longer follows the router: instead of the router's, which is left out from
// then on, or beside it (keep), which is off then. It does what the router's
// did, in the same profiles, with lists of its own.
func makeOwn(cfg *config.Config, states map[string]*followed, id int, keep bool) error {
	i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == id && p.From != nil })
	if i < 0 {
		return errNotFollowed
	}
	p := cfg.Policies[i]
	from, folder := *p.From, p.Folder
	f := states[from.Router]
	if f == nil || f.IDs[from.ID] != id {
		return errNotFollowed
	}
	p.From, p.UID, p.Folder = nil, "", ""
	if x := slices.IndexFunc(cfg.Folders, func(x config.Folder) bool { return x.From != nil && x.From.Router == from.Router }); x >= 0 {
		p.Folder = cfg.Folders[x].Parent
	}
	on := !offWithin(cfg, folder, p.Folder)
	names := map[string]string{}
	for i, n := range ownLists(cfg, p.Lists) {
		names[p.Lists[i]] = n
	}
	p.RenameLists(names)
	p.Domains = ownExtensions(cfg, p.Domains)
	if config.IsHiss(p.Domains) && slices.Contains(config.ExtensionsIn(p.Domains), noExtension) {
		return errors.New("its rules ask for an extension by a name that is put together or a parameter, so they cannot ask your copy of it: write the name itself into extension(...) on the router first")
	}
	p.JoinTab()
	cfg.HoldTab(&p, cfg, cfg.Policies[i]) // the router carried out the MITM rules in its text
	if keep {
		p.ID = 1
		for _, x := range cfg.Policies {
			p.ID = max(p.ID, x.ID+1)
		}
		for _, x := range states {
			for _, id := range x.IDs {
				p.ID = max(p.ID, id+1)
			}
		}
	}
	for k := range cfg.Profiles {
		of := slices.Clone(cfg.Profiles[k].Policies)
		if at := slices.Index(of, id); at >= 0 {
			of[at] = p.ID
		}
		if !on { // it leaves the folder that had it off
			of = slices.DeleteFunc(of, func(x int) bool { return x == p.ID })
		}
		cfg.Profiles[k].Policies = of
	}
	p.Enabled = p.Enabled && on
	f.Mine = append(f.Mine, p.ID)
	// It goes in front of the router's policies, or behind them when it was
	// the last: a folder's policies stand together in the apps, so between
	// them it would show at another place than it has. One from the middle
	// thus comes before some that were tried earlier; one that takes all
	// traffic would leave those nothing, so it goes behind.
	first, last := i, i
	for k, x := range cfg.Policies {
		if x.From != nil && x.From.Router == from.Router {
			first, last = min(first, k), max(last, k)
		}
	}
	to := first
	if i > first && (i == last || p.AllTraffic) {
		to = last + 1
	}
	cfg.Policies = slices.Insert(slices.Clone(cfg.Policies), to, p)
	if to <= i {
		i++
	}
	if keep {
		cfg.Policies[i].Enabled = false
		return nil
	}
	cfg.Policies = slices.Delete(cfg.Policies, i, i+1)
	delete(f.IDs, from.ID)
	delete(f.On, from.ID)
	delete(f.Known, from.ID)
	if f.Own == nil {
		f.Own = map[int][]string{}
	}
	for _, rp := range f.Policies.Policies {
		if rp.ID == from.ID {
			f.Own[from.ID] = routerMarks(rp)
		}
	}
	return nil
}

// ownLists are lists of the person that say the same as those of these
// names: the router's change with the router.
func ownLists(cfg *config.Config, names []string) []string {
	out := slices.Clone(names)
	for i, name := range out {
		l, ok := cfg.List(name)
		if !ok || l.From == nil {
			continue
		}
		same := slices.IndexFunc(cfg.RuleLists, func(o config.RuleList) bool { return o.From == nil && listMark(o) == listMark(l) })
		if same < 0 {
			same = len(cfg.RuleLists)
			own := l
			own.From = nil
			own.Name = freeLabel(name, func(n string) bool {
				return slices.ContainsFunc(cfg.RuleLists, func(o config.RuleList) bool { return strings.EqualFold(o.Name, n) })
			})
			cfg.RuleLists = append(cfg.RuleLists, own)
		}
		out[i] = cfg.RuleLists[same].Name
	}
	return out
}

// putLists puts the router's rule lists in cfg.
func (f *followed) putLists(cfg *config.Config, saved config.Router, x found) {
	index := func(name string) int {
		return slices.IndexFunc(cfg.RuleLists, func(l config.RuleList) bool { return l.Name == name })
	}
	if f.Lists == nil {
		f.Lists, f.KnownLists = map[string]string{}, map[string][]string{}
	}
	for _, l := range f.shown().Lists {
		here, ok := f.Lists[l.Name]
		i := index(here)
		if !ok || i >= 0 && !x.lists[l.Name] {
			here = l.Name
			if index(here) >= 0 {
				here = freeLabel(l.Name+" ("+routerName(saved)+")", func(n string) bool { return index(n) >= 0 })
			}
			f.Lists[l.Name], i = here, -1
		}
		made := config.RuleList{Name: here, Description: l.Description, Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs, From: &config.Origin{Router: saved.Key, Name: l.Name}}
		f.KnownLists[l.Name] = remember(f.KnownLists[l.Name], listMark(made))
		if i >= 0 {
			cfg.RuleLists[i] = made
		} else {
			cfg.RuleLists = append(cfg.RuleLists, made)
		}
	}
}

// dropLists takes the lists away that the router's policies do not use any
// more, but for one that a policy of the person uses.
func (f *followed) dropLists(cfg *config.Config, x found) {
	shown := f.shown().Lists
	for _, theirs := range slices.Collect(maps.Keys(f.Lists)) {
		if slices.ContainsFunc(shown, func(l follow.List) bool { return l.Name == theirs }) {
			continue
		}
		here := f.Lists[theirs]
		if x.lists[theirs] && !slices.ContainsFunc(cfg.Policies, func(p config.Policy) bool { return slices.Contains(p.Lists, here) }) {
			cfg.RuleLists = slices.DeleteFunc(cfg.RuleLists, func(l config.RuleList) bool { return l.Name == here })
		}
		delete(f.Lists, theirs)
		delete(f.KnownLists, theirs)
	}
}

// extensionAt is where the extension of this name is, -1 if nowhere.
func extensionAt(cfg *config.Config, name string) int {
	return slices.IndexFunc(cfg.Extensions, func(e config.Extension) bool { return match.ExtensionKey(e.Name) == match.ExtensionKey(name) })
}

// freeExtension is a name for another extension that nothing in cfg has and no
// rule in used names.
func freeExtension(cfg *config.Config, used map[string]bool, name string) string {
	try := name
	for n := 2; extensionAt(cfg, try) >= 0 || used[match.ExtensionKey(try)]; n++ {
		end := fmt.Sprintf("-%d", n)
		for len(name)+len(end) > 64 { // CheckExtensionName
			_, size := utf8.DecodeLastRuneInString(name)
			name = name[:len(name)-size]
		}
		try = name + end
	}
	return try
}

// extensionsUsed are the extensions (match.ExtensionKey) that the policies
// name, in rules (but not those of the policies with these ids) or in lines
// about what they intercept, which are always the person's.
func extensionsUsed(cfg *config.Config, but map[int]bool) map[string]bool {
	used := map[string]bool{}
	for _, p := range cfg.Policies {
		if !but[p.ID] {
			for _, n := range config.ExtensionsIn(p.Domains) {
				used[match.ExtensionKey(n)] = true
			}
		}
		names := config.TabExtensions(p.MITM)
		for _, t := range cfg.TabTexts(p) {
			names = append(names, config.TabExtensions(strings.Split(t, "\n"))...)
		}
		if p.MITMAgreed != nil {
			names = append(names, config.TabExtensions(p.MITMAgreed.Lines)...)
			for _, t := range p.MITMAgreed.Texts {
				names = append(names, config.TabExtensions(strings.Split(t, "\n"))...)
				names = append(names, config.ExtensionsIn(strings.Split(t, "\n"))...)
			}
		}
		for _, n := range names {
			used[match.ExtensionKey(n)] = true
		}
	}
	return used
}

func codeMark(code string) string {
	h := sha256.Sum256([]byte(code))
	return "code " + hex.EncodeToString(h[:16])
}

// putExtensions puts the extensions that the router's rules name in cfg. Here
// too each runs only once the person of this device allowed its code (package
// keep). None gets a name that a rule of another policy has, and one that the
// router lacks a name that nothing has: neither's rules are to ask the
// other's.
func (f *followed) putExtensions(cfg *config.Config, saved config.Router, x found) {
	shown, was := f.shown(), f.Extensions
	asked := scriptsOf(shown.Policies)
	if len(asked) == 0 {
		return
	}
	used, names, missing := extensionsUsed(cfg, x.ids()), map[string]string{}, []string{}
	for _, name := range asked {
		key := match.ExtensionKey(name)
		here, i := was[key], -1
		if x.scripts[key] {
			i = extensionAt(cfg, here)
		}
		k := slices.IndexFunc(shown.Extensions, func(e follow.Extension) bool { return match.ExtensionKey(e.Name) == key })
		if k < 0 {
			if i >= 0 && !used[match.ExtensionKey(here)] {
				cfg.Extensions = slices.Delete(cfg.Extensions, i, i+1)
			}
			missing = append(missing, name)
			continue
		}
		e := shown.Extensions[k]
		// Its name is kept while an old copy of the settings lacks it.
		if i < 0 && (len(f.KnownExtensions[key]) == 0 || extensionAt(cfg, here) >= 0) {
			here = freeExtension(cfg, used, e.Name)
		}
		if now := match.ExtensionKey(here); i >= 0 && now != key && !used[now] && !used[key] && !x.kept[key] && extensionAt(cfg, e.Name) < 0 {
			here = e.Name // what had its name is gone
		}
		names[key] = here
		made := config.Extension{Name: here, Code: e.Code, From: &config.Origin{Router: saved.Key, Name: e.Name}}
		if f.KnownExtensions == nil {
			f.KnownExtensions = map[string][]string{}
		}
		f.KnownExtensions[key] = remember(f.KnownExtensions[key], codeMark(e.Code))
		if i >= 0 {
			cfg.Extensions[i] = made
		} else {
			cfg.Extensions = append(cfg.Extensions, made)
		}
	}
	maps.Copy(used, x.kept)
	for _, name := range missing {
		key := match.ExtensionKey(name)
		names[key] = was[key]
		if h := match.ExtensionKey(was[key]); h == "" || used[h] || extensionAt(cfg, h) >= 0 {
			names[key] = freeExtension(cfg, used, name)
		}
		used[match.ExtensionKey(names[key])] = true
		delete(f.KnownExtensions, key)
	}
	for key, here := range was { // for dropExtensions
		if _, ok := names[key]; !ok {
			names[key] = here
		}
	}
	f.Extensions = names
}

// dropExtensions takes those away that the router's rules do not name any
// more, but for one that the person uses.
func (f *followed) dropExtensions(cfg *config.Config, x found) {
	if len(f.Extensions) == 0 {
		return
	}
	asked, used := map[string]bool{}, extensionsUsed(cfg, nil)
	for _, name := range scriptsOf(f.shown().Policies) {
		asked[match.ExtensionKey(name)] = true
	}
	for _, key := range slices.Collect(maps.Keys(f.Extensions)) {
		if asked[key] {
			continue
		}
		if here := f.Extensions[key]; x.scripts[key] && !used[match.ExtensionKey(here)] {
			if i := extensionAt(cfg, here); i >= 0 {
				cfg.Extensions = slices.Delete(cfg.Extensions, i, i+1)
			}
		}
		delete(f.Extensions, key)
		delete(f.KnownExtensions, key)
	}
	if len(f.Extensions) == 0 {
		f.Extensions, f.KnownExtensions = nil, nil
	}
}

// noExtension is a name that no extension can have (match.CheckExtensionName): one
// that a rule in Hiss asks for by it gives no answer.
const noExtension = "not known"

// clashes is err, or what the person can do about it: rules in Hiss that are right
// on the router can be wrong here once a name in them became noExtension.
func clashes(cfg *config.Config, err error) error {
	for _, p := range cfg.Policies {
		if text := strings.Join(p.Domains, "\n"); p.From == nil || !config.IsHiss(p.Domains) || !strings.Contains(text, noExtension) {
			continue
		} else if _, errs := config.CompileText(text, nil); len(errs) > 0 {
			return fmt.Errorf("the policy %q of the router asks for an extension by a name that is put together or a parameter, and another extension on this device has the same name as one of the router's: rename that one", p.Name)
		}
	}
	return err
}

// renamed are rules with the names that to has for the extensions they ask.
func renamed(rules []string, to func(name string) string) []string {
	if config.IsHiss(rules) {
		return strings.Split(hiss.RenameExtensions(strings.Join(rules, "\n"), func(name string) string {
			if name == "" || name == noExtension {
				return noExtension
			}
			if now := to(name); match.ExtensionKey(now) != match.ExtensionKey(name) {
				return now
			}
			return name // it is the same one: what cannot be told stays as it is
		}), "\n")
	}
	out := slices.Clone(rules)
	for i := range out {
		out[i] = match.RenameExtension(out[i], to)
	}
	return out
}

// ownExtensions are the rules with extensions of the person's that have the
// same code: the router's change with the router. The device asks about them
// again.
func ownExtensions(cfg *config.Config, rules []string) []string {
	return renamed(rules, func(name string) string {
		at := extensionAt(cfg, name)
		if at < 0 || cfg.Extensions[at].From == nil {
			return name
		}
		code := cfg.Extensions[at].Code
		same := slices.IndexFunc(cfg.Extensions, func(e config.Extension) bool { return e.From == nil && e.Code == code })
		if same < 0 {
			same = len(cfg.Extensions)
			cfg.Extensions = append(cfg.Extensions, config.Extension{Name: freeExtension(cfg, extensionsUsed(cfg, nil), cfg.Extensions[at].From.Name), Code: code})
		}
		return cfg.Extensions[same].Name
	})
}

// rulesHere are rules of the router with the names that its extensions have
// here.
func (f *followed) rulesHere(rules []string) []string {
	if len(f.Extensions) == 0 {
		return rules
	}
	return renamed(rules, func(name string) string { return cmp.Or(f.Extensions[match.ExtensionKey(name)], name) })
}

// rulesThere are rules of here with the names of the router's extensions.
func (f *followed) rulesThere(rules []string) (out []string, err error) {
	names := map[string]string{}
	for _, theirs := range scriptsOf(f.shown().Policies) {
		names[match.ExtensionKey(f.Extensions[match.ExtensionKey(theirs)])] = theirs
	}
	out = renamed(rules, func(name string) string {
		if theirs := names[match.ExtensionKey(name)]; theirs != "" {
			return theirs
		}
		err = fmt.Errorf("the extension %q is not on the router: use one of the router's extensions", name)
		return name
	})
	if err == nil && config.IsHiss(out) && slices.Contains(config.ExtensionsIn(out), noExtension) {
		err = errors.New("an extension of the router has another name here, so the text of the rules is not the router's: change it on the router's page")
	}
	return out, err
}

// tunnel is what a tunnel of the router is here: a tunnel of the device,
// followVia or followBlock.
func (f *followed) tunnel(cfg *config.Config, saved config.Router, t follow.Tunnel) string {
	choice := f.Tunnels[t.ID]
	if _, ok := cfg.Tunnel(choice); ok || choice == followBlock {
		return choice
	}
	if choice != followVia {
		name := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
		for _, own := range cfg.Tunnels {
			if t.Name != "" && name(own.Name) == name(t.Name) {
				return own.ID
			}
		}
	}
	if saved.Tunnel != "" {
		return followVia
	}
	return followBlock
}

// policy is a policy of the router on this device, without its id and what
// the person sets.
func (f *followed) policy(cfg *config.Config, saved config.Router, rp follow.Policy) config.Policy {
	p := config.Policy{Name: rp.Name, Country: strings.ToUpper(strings.TrimSpace(rp.Country)), DropMode: rp.DropMode,
		Domains: f.rulesHere(rp.Domains), ASNs: rp.ASNs, CIDRs: rp.CIDRs, Leak: followLeak(rp.Leak),
		AtRouters: map[string]config.Place{saved.Key: {Action: config.PlaceRouterDecides}},
		From:      &config.Origin{Router: saved.Key, ID: rp.ID}}
	switch rp.Selection {
	case "", config.SelectPriority:
	case config.SelectSpeed, config.SelectBalanced:
		p.Selection = rp.Selection
	default:
		p.Selection = config.SelectLatency
	}
	p.Lists = rp.Lists
	p.RenameLists(f.Lists)
	// Such a policy's rules only block.
	p.AllTraffic, p.AllTrafficRules = rp.Whole, rp.Whole && len(rp.Domains)+len(rp.ASNs)+len(rp.CIDRs)+len(rp.Lists) > 0
	kill, via := rp.KillSwitch, false
	for _, t := range rp.Tunnels {
		switch id := f.tunnel(cfg, saved, t); id {
		case followVia:
			kill, via = true, true
		case followBlock:
			kill = true
		default:
			if !slices.Contains(p.Tunnels, id) {
				p.Tunnels = append(p.Tunnels, id)
			}
		}
	}
	switch {
	case len(p.Tunnels) > 0:
		p.Action = config.ActionTunnel
		p.OtherRouters = config.Place{Action: config.ActionTunnel}
	case via:
		p.Action, p.Via, p.ViaFallback = config.ActionVia, saved.Key, config.FallbackBlock
		p.OtherRouters = config.Place{Action: config.ActionVia, Via: saved.Key}
		if rp.Offered {
			// By name, so away the device can go straight to the policy's
			// server on a pass (awayDirects).
			p.AtRouters[saved.Key] = config.Place{Action: config.PlaceRouterPolicy, RouterPolicy: rp.Name}
		}
	default:
		p.Action, kill = config.ActionBlock, true
		p.OtherRouters = config.Place{Action: config.ActionBlock}
	}
	p.KillSwitch = config.Ptr(kill)
	return p
}

// followLeak sets every field, so that no folder or global setting of the
// device takes part.
func followLeak(l follow.Leak) config.Leak {
	out := config.Leak{DNSServer: l.DNSServer, DNSProtocol: l.DNSProtocol, DNSTLSName: l.DNSTLSName, DNSDoHPath: l.DNSDoHPath,
		BlockDoT: config.Ptr(l.BlockDoT), OwnDoT: true, BlockDoH: config.Ptr(l.BlockDoH), OwnDoH: true,
		BlockQUIC: config.Ptr(l.BlockQUIC), WebRTC: config.Ptr(l.WebRTC), IPv6: config.LeakIPv6Tunnel}
	if l.DNSServer == "" {
		out.DNSServer, out.DNSProtocol, out.DNSTLSName, out.DNSDoHPath = config.DNSAnnounced, "", "", ""
	}
	if l.BlockIPv6 {
		out.IPv6 = config.LeakIPv6Block
	}
	return out
}

// edit is the change of the router's policy that makes a followed policy
// from now to want, both as they are here.
func (f *followed) edit(cfg *config.Config, now, want config.Policy) (follow.Edit, error) {
	i := slices.IndexFunc(f.Policies.Policies, func(p follow.Policy) bool { return now.From != nil && p.ID == now.From.ID })
	if i < 0 {
		return follow.Edit{}, errors.New("the router does not have this policy any more")
	}
	e := follow.Edit{Base: f.Policies.Policies[i]}
	e.New = e.Base
	n := &e.New
	change := func(is bool, do func()) {
		if is {
			do()
		}
	}
	change(want.Name != now.Name, func() { n.Name = strings.TrimSpace(want.Name) })
	change(want.Country != now.Country, func() { n.Country = want.Country })
	change(want.DropMode != now.DropMode, func() { n.DropMode = cmp.Or(want.DropMode, config.DropReject) })
	change(want.Selection != now.Selection, func() { n.Selection = cmp.Or(want.Selection, config.SelectPriority) })
	if config.On(want.KillSwitch) != config.On(now.KillSwitch) {
		// Here it is on whatever the router says: switched off, it would go
		// off for the router's other devices only.
		saved, _ := cfg.SavedRouter(now.From.Router)
		if f.killForced(cfg, saved, e.Base) {
			return e, errors.New("the kill switch is always on here while one of the policy's tunnels is not on this device: change it on the router's page")
		}
		n.KillSwitch = config.On(want.KillSwitch)
	}
	if names, ok := config.UsedLists(want.Domains); ok {
		want.Lists = names
	}
	theirs := map[string]string{} // the router's names of its lists
	for k, v := range f.Lists {
		theirs[v] = k
	}
	if !slices.Equal(want.Domains, now.Domains) {
		var err error
		if n.Domains, err = f.rulesThere(config.RenameInRules(want.Domains, theirs)); err != nil {
			return e, err
		}
	}
	change(!slices.Equal(want.CIDRs, now.CIDRs), func() { n.CIDRs = want.CIDRs })
	change(!slices.Equal(want.ASNs, now.ASNs), func() { n.ASNs = want.ASNs })
	if !slices.Equal(want.Lists, now.Lists) {
		n.Lists = nil
		for _, here := range want.Lists {
			if theirs[here] == "" {
				return e, fmt.Errorf("the rule list %q is not on the router: use one of the router's lists", here)
			}
			n.Lists = append(n.Lists, theirs[here])
		}
	}
	a, b, l := now.Leak, want.Leak, &n.Leak
	change(config.On(a.BlockDoT) != config.On(b.BlockDoT), func() { l.BlockDoT = config.On(b.BlockDoT) })
	change(config.On(a.BlockDoH) != config.On(b.BlockDoH), func() { l.BlockDoH = config.On(b.BlockDoH) })
	change(config.On(a.BlockQUIC) != config.On(b.BlockQUIC), func() { l.BlockQUIC = config.On(b.BlockQUIC) })
	change(config.On(a.WebRTC) != config.On(b.WebRTC), func() { l.WebRTC = config.On(b.WebRTC) })
	change(a.IPv6 != b.IPv6, func() { l.BlockIPv6 = b.IPv6 == config.LeakIPv6Block })
	change(a.DNSServer != b.DNSServer || a.DNSProtocol != b.DNSProtocol || a.DNSTLSName != b.DNSTLSName || a.DNSDoHPath != b.DNSDoHPath, func() {
		l.DNSServer, l.DNSProtocol, l.DNSTLSName, l.DNSDoHPath = b.Server(), b.DNSProtocol, b.DNSTLSName, b.DNSDoHPath
		if l.DNSServer == "" {
			l.DNSProtocol, l.DNSTLSName, l.DNSDoHPath = "", "", ""
		}
	})
	// The rest is not the router's to change from here.
	if want.AllTraffic != now.AllTraffic || !slices.Equal(want.Apps, now.Apps) || !slices.Equal(want.ExcludeApps, now.ExcludeApps) ||
		!slices.Equal(want.Tunnels, now.Tunnels) || want.Action != now.Action || !reflect.DeepEqual(want.Leak.DoHCanary, now.Leak.DoHCanary) {
		return e, errors.New("only the name, rules and protection of a router's policy can be changed from here")
	}
	return e, nil
}

// killForced tells whether a policy's kill switch is on here because a tunnel
// of it is not on this device, whatever it is on the router.
func (f *followed) killForced(cfg *config.Config, saved config.Router, rp follow.Policy) bool {
	return len(rp.Tunnels) == 0 || slices.ContainsFunc(rp.Tunnels, func(t follow.Tunnel) bool {
		id := f.tunnel(cfg, saved, t)
		return id == followVia || id == followBlock
	})
}

// goesByDevice finds code that may read c.device.
var goesByDevice = regexp.MustCompile(`\bdevice\b`)

// notes say what of a policy is not here as it is on the router.
func (f *followed) notes(cfg *config.Config, saved config.Router, rp follow.Policy) []string {
	out := []string{}
	var lacks []string
	p := f.policy(cfg, saved, rp)
	for _, t := range rp.Tunnels {
		if id := f.tunnel(cfg, saved, t); id == followVia || id == followBlock {
			lacks = append(lacks, cmp.Or(t.Name, t.ID))
		}
	}
	switch {
	case p.Action == config.ActionVia:
		out = append(out, "None of its tunnels is on this device: away from the router, its connections go through the router.")
	case p.Action == config.ActionBlock:
		out = append(out, "None of its tunnels is on this device: away from the router, its connections are blocked.")
	case len(lacks) > 0:
		out = append(out, fmt.Sprintf("Not on this device: %s. While its other tunnels are down, its connections are blocked.", strings.Join(lacks, ", ")))
	}
	if names := config.ExtensionsIn(p.Domains); len(names) > 0 {
		out = append(out, fmt.Sprintf("Its rules ask extensions of the router: %s. Each runs on this device only after you have allowed its code here.", strings.Join(names, ", ")))
		if slices.ContainsFunc(cfg.Extensions, func(x config.Extension) bool {
			return strings.Contains(x.Code, "device") && goesByDevice.MatchString(x.Code) && slices.ContainsFunc(names, func(n string) bool { return match.ExtensionKey(n) == match.ExtensionKey(x.Name) })
		}) {
			out = append(out, "Its extensions ask for the name of the device, which they are told on the router only: they can answer differently here.")
		}
	}
	if rp.Content {
		out = append(out, "Its rules for the contents of pages work on the router only.")
	}
	if rp.IgnoreCNAME {
		out = append(out, "The router goes by the name asked only. Here a site's other names count too.")
	}
	return out
}
