package policysync

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/match"
)

// What the person keeps on this device (OnlyHere and RulesHere in package
// config) never gets into a round. here takes it out of the settings before one
// and puts it back after. To the round the other devices' version of such a
// thing is there in its place, as it was after the last round (State.Local):
// nothing about it was changed or deleted here.
type here struct {
	// whole are the settings as they are, and shared what the round is about.
	whole, shared *config.Config
	local         *Doc
	ownSwitches   bool
	ownDNS        bool
	wasLent       map[string][]string

	items   items // what is kept here, for the next round
	held    set   // policies (uids) that wait: not kept here on purpose
	lent    map[string][]string
	notices []Notice

	// movedIn: the others' version comes in the place of this device's, or of
	// none.
	movedIn items
	// The things kept here.
	policies, profiles                           map[int]bool
	exits, folders, lists, mitmLists, extensions set
	off                                          map[int]bool // kept policies that are off now

	asked map[string]asksFor // by asks
}

// hereInput is what a round knows of it.
type hereInput struct {
	config *config.Config
	state  *State
	// removing is what the person wants taken from the other devices, and
	// taking what is on all devices again, as the others have it.
	removing, taking items
	ownSwitches      bool
	ownDNS           bool
	cloud            *Doc
}

func (in hereInput) split() (*here, error) {
	h := &here{
		whole: clone(in.config), local: in.state.Local.clone(), ownSwitches: in.ownSwitches, ownDNS: in.ownDNS, wasLent: in.state.Lent,
		items: items{}, held: set{}, movedIn: items{}, policies: map[int]bool{}, profiles: map[int]bool{}, off: map[int]bool{},
		exits: set{}, folders: set{}, lists: set{}, mitmLists: set{}, extensions: set{},
	}
	h.markWithin()
	h.shared = clone(h.whole)
	before := itemsOf(in.state.Here)
	// What was deleted there meanwhile cannot be taken: the version here stays,
	// and stays here.
	taking := items{}
	for i := range in.taking {
		if in.cloud == nil || in.cloud.at(i) != nil {
			taking[i] = true
		}
	}
	if !in.ownDNS && len(in.state.Lent)+len(before)+len(in.removing)+len(taking) == 0 && !keepsSomething(h.whole) {
		return h, nil
	}
	return h, h.split(before, in.removing, taking)
}

func (h *here) takenIDs() takenIDs {
	t := takenIDs{exits: set{}}
	for _, p := range h.whole.Policies {
		t.policy = max(t.policy, p.ID)
	}
	for _, p := range h.whole.Profiles {
		t.profile = max(t.profile, p.ID)
	}
	for _, e := range h.whole.Exits {
		t.exits[e.ID] = true
	}
	return t
}

// markWithin: what is in a folder of this device has the mark itself, so that
// moving it out shares nothing.
func (h *here) markWithin() {
	c, own := h.whole, set{}
	for _, f := range c.Folders {
		if folderIsHere(c, f) {
			own[f.Name] = true
		}
	}
	for i := range c.Folders {
		if f := &c.Folders[i]; own[f.Name] {
			f.OnlyHere = true
		}
	}
	for i := range c.Policies {
		if p := &c.Policies[i]; p.From == nil && own[p.Folder] {
			p.OnlyHere = true
		}
	}
}

func folderIsHere(c *config.Config, f config.Folder) bool {
	return f.From == nil && slices.ContainsFunc(chain(c, f.Name), func(f config.Folder) bool { return f.OnlyHere })
}

func policyIsHere(c *config.Config, p config.Policy) bool {
	return p.From == nil && (p.OnlyHere || slices.ContainsFunc(chain(c, p.Folder), func(f config.Folder) bool { return f.OnlyHere && f.From == nil }))
}

func keepsSomething(c *config.Config) bool {
	return slices.ContainsFunc(c.Policies, func(p config.Policy) bool { return p.OnlyHere || p.RulesHere != nil }) ||
		slices.ContainsFunc(c.Profiles, func(p config.Profile) bool { return p.OnlyHere }) ||
		slices.ContainsFunc(c.Exits, func(e config.Exit) bool { return e.OnlyHere }) ||
		slices.ContainsFunc(c.Folders, func(f config.Folder) bool { return f.OnlyHere }) ||
		slices.ContainsFunc(c.RuleLists, func(l config.RuleList) bool { return l.OnlyHere }) ||
		slices.ContainsFunc(c.MITMLists, func(l config.MITMList) bool { return l.OnlyHere }) ||
		slices.ContainsFunc(c.Extensions, func(x config.Extension) bool { return x.OnlyHere })
}

// ownItems are the things of these settings that are the person's own, not a
// router's.
func ownItems(c *config.Config) items {
	out := items{}
	add := func(k kind, name string, own bool) {
		if own && name != "" {
			out[item(k, name)] = true
		}
	}
	for _, p := range c.Policies {
		add(policies, p.UID, p.From == nil)
	}
	for _, p := range c.Profiles {
		add(profiles, p.UID, p.From == nil)
	}
	for _, e := range c.Exits {
		add(exits, e.UID, true)
	}
	for _, f := range c.Folders {
		add(folders, f.Name, f.From == nil)
	}
	for _, l := range c.RuleLists {
		add(lists, l.Name, l.From == nil)
	}
	for _, l := range c.MITMLists {
		add(mitmLists, l.Name, true)
	}
	for _, x := range c.Extensions {
		add(extensions, match.ExtensionKey(x.Name), x.From == nil)
	}
	return out
}

func (h *here) split(before, removing, taking items) error {
	c, s := h.whole, h.shared
	keep := func(k kind, name string) {
		if name != "" {
			h.items[item(k, name)] = true
		}
	}
	var pols []config.Policy
	for _, p := range c.Policies {
		if policyIsHere(c, p) {
			h.policies[p.ID] = true
			keep(policies, p.UID)
		}
	}
	for _, p := range c.Policies {
		if !h.policies[p.ID] {
			pols = append(pols, withoutHere(p))
		}
	}
	s.Policies = pols
	for _, p := range c.Profiles {
		if p.OnlyHere && p.From == nil {
			h.profiles[p.ID] = true
			keep(profiles, p.UID)
		}
	}
	s.Profiles = slices.DeleteFunc(s.Profiles, func(p config.Profile) bool { return h.profiles[p.ID] })
	for _, e := range c.Exits {
		if e.OnlyHere {
			h.exits[e.ID] = true
			keep(exits, e.UID)
		}
	}
	s.Exits = slices.DeleteFunc(s.Exits, func(e config.Exit) bool { return h.exits[e.ID] })
	for _, f := range c.Folders {
		if folderIsHere(c, f) {
			h.folders[f.Name] = true
			keep(folders, f.Name)
		}
	}
	s.Folders = slices.DeleteFunc(s.Folders, func(f config.Folder) bool { return h.folders[f.Name] })
	for _, l := range c.RuleLists {
		if l.OnlyHere && l.From == nil {
			h.lists[l.Name] = true
			keep(lists, l.Name)
		}
	}
	s.RuleLists = slices.DeleteFunc(s.RuleLists, func(l config.RuleList) bool { return l.From == nil && h.lists[l.Name] })
	for _, l := range c.MITMLists {
		if l.OnlyHere {
			h.mitmLists[l.Name] = true
			keep(mitmLists, l.Name)
		}
	}
	s.MITMLists = slices.DeleteFunc(s.MITMLists, func(l config.MITMList) bool { return h.mitmLists[l.Name] })
	for _, x := range c.Extensions {
		if x.OnlyHere && x.From == nil {
			h.extensions[match.ExtensionKey(x.Name)] = true
			keep(extensions, match.ExtensionKey(x.Name))
		}
	}
	s.Extensions = slices.DeleteFunc(s.Extensions, func(x config.Extension) bool { return x.From == nil && h.extensions[match.ExtensionKey(x.Name)] })

	// Of these only the number stays: the round puts the others' version in.
	taken := items{}
	for i := range taking {
		if !h.items[i] || removing[i] || h.local.at(i) == nil {
			continue
		}
		taken[i] = true
		delete(h.items, i)
		switch i.kind() {
		case policies:
			for _, p := range c.Policies {
				if p.UID == i.Name {
					delete(h.policies, p.ID)
				}
			}
		case profiles:
			for _, p := range c.Profiles {
				if p.UID == i.Name {
					delete(h.profiles, p.ID)
				}
			}
		case exits:
			for _, e := range c.Exits {
				if e.UID == i.Name {
					delete(h.exits, e.ID)
				}
			}
		case folders:
			delete(h.folders, i.Name)
		case lists:
			delete(h.lists, i.Name)
		case mitmLists:
			delete(h.mitmLists, i.Name)
		case extensions:
			delete(h.extensions, i.Name)
		}
	}

	// The others' version stands there: it is kept here, or was until its
	// version here was deleted.
	kept := maps.Clone(h.items)
	stands := func(i Item, isHere bool) bool {
		return !removing[i] && (kept[i] || taken[i] || before[i] && !isHere)
	}
	maps.Copy(h.movedIn, taken)
	own := ownItems(c)
	for i := range before {
		if !own[i] && stands(i, false) {
			h.movedIn[i] = true
		}
	}
	if err := h.others(stands); err != nil {
		return err
	}
	h.holdBack()
	if err := h.othersPolicies(stands); err != nil {
		return err
	}
	h.placeSharedFolders()
	// The others hear of no default profile that they do not have.
	if h.profiles[s.DefaultProfile] {
		s.DefaultProfile = 0
		if i := profileAt(s.Profiles, h.local.DefaultProfile); i >= 0 {
			s.DefaultProfile = s.Profiles[i].ID
		}
	}
	if h.profiles[s.ProfilePick] {
		s.ProfilePick = 0
	}
	if h.ownDNS {
		return h.local.DNS.putDNS(s)
	}
	return nil
}

func profileAt(all []config.Profile, uid string) int {
	return slices.IndexFunc(all, func(p config.Profile) bool { return uid != "" && p.UID == uid })
}

// behind is the place behind the last of all that is one of these names.
func behind[T any](all []T, names set, name func(T) string) int {
	for i := len(all) - 1; i >= 0; i-- {
		if names[name(all[i])] {
			return i + 1
		}
	}
	return 0
}

// putOthers puts things that the other devices have where they stand there.
func putOthers[T any](h *here, k kind, to *[]T, name func(T) string, stands func(Item, bool) bool, make func(Fields) (T, error)) error {
	has, ahead := set{}, set{}
	for _, x := range *to {
		has[name(x)] = true
	}
	for _, f := range *h.local.list(k) {
		n := f.text(k.key())
		if k == extensions {
			n = match.ExtensionKey(n)
		}
		if n != "" && stands(item(k, n), has[n]) {
			x, err := make(f)
			if err != nil {
				return err
			}
			*to = slices.Insert(*to, behind(*to, ahead, name), x)
		}
		ahead[n] = true
	}
	return nil
}

func policyUID(p config.Policy) string   { return p.UID }
func profileUID(p config.Profile) string { return p.UID }
func exitUID(e config.Exit) string       { return e.UID }

// others puts in what the other devices have: all but policies.
func (h *here) others(stands func(Item, bool) bool) error {
	c, s := h.whole, h.shared
	// A policy of theirs can name an exit that was deleted here.
	used, hasPolicy := set{}, set{}
	for _, p := range c.Policies {
		hasPolicy[p.UID] = true
	}
	for _, f := range h.local.Policies {
		if u := f.text("uid"); u != "" && stands(item(policies, u), hasPolicy[u]) {
			for _, e := range f.exitsNamed() {
				used[e] = true
			}
		}
	}
	ids, given := map[string]string{}, set{}
	for _, e := range c.Exits {
		if ids[e.UID] == "" {
			ids[e.UID] = e.ID
		}
		given[e.ID] = true
	}
	hasExit := set{}
	for _, e := range s.Exits {
		hasExit[e.UID] = true
	}
	next := 1
	err := putOthers(h, exits, &s.Exits, exitUID, func(i Item, _ bool) bool {
		u := i.Name
		return !hasExit[u] && (stands(i, ids[u] != "") || used[u])
	}, func(f Fields) (config.Exit, error) {
		e, err := into[config.Exit](f.without("id"))
		e.ID = ids[e.UID]
		for ; e.ID == ""; next++ {
			if id := fmt.Sprintf("e%d", next); given.insert(id) {
				e.ID = id
			}
		}
		return e, err
	})
	if err != nil {
		return err
	}
	err = putOthers(h, folders, &s.Folders, func(f config.Folder) string { return f.Name }, stands, func(f Fields) (config.Folder, error) {
		n, err := into[config.Folder](f)
		if h.ownSwitches {
			i := slices.IndexFunc(c.Folders, func(f config.Folder) bool { return f.Name == n.Name })
			n.Off = i >= 0 && c.Folders[i].Off
		}
		return n, err
	})
	if err != nil {
		return err
	}
	if err := putOthers(h, lists, &s.RuleLists, func(l config.RuleList) string { return l.Name }, stands, into[config.RuleList]); err != nil {
		return err
	}
	if err := putOthers(h, mitmLists, &s.MITMLists, func(l config.MITMList) string { return l.Name }, stands, into[config.MITMList]); err != nil {
		return err
	}
	if err := putOthers(h, extensions, &s.Extensions, func(x config.Extension) string { return match.ExtensionKey(x.Name) }, stands, into[config.Extension]); err != nil {
		return err
	}
	number := h.takenIDs().profile
	err = putOthers(h, profiles, &s.Profiles, profileUID, stands, func(f Fields) (config.Profile, error) {
		p, err := into[config.Profile](f.without("policies", "id"))
		if i := profileAt(c.Profiles, p.UID); i >= 0 {
			p.ID = c.Profiles[i].ID
		} else {
			number++
			p.ID = number
		}
		return p, err
	})
	if err != nil {
		return err
	}
	h.othersProfiles()
	return nil
}

// othersProfiles: a profile that only the others have now runs what it runs
// there, and has the routers that it has there.
func (h *here) othersProfiles() {
	c, s := h.whole, h.shared
	kept, has := map[int]bool{}, map[int]bool{}
	for _, p := range c.Profiles {
		kept[p.ID] = !h.profiles[p.ID]
	}
	uids := map[string]int{}
	for _, p := range s.Policies {
		has[p.ID] = true
		if _, ok := uids[p.UID]; !ok && p.UID != "" {
			uids[p.UID] = p.ID
		}
	}
	there, pols := byKey(h.local.Profiles, "uid"), byKey(h.local.Policies, "uid")
	for i := range s.Profiles {
		p := &s.Profiles[i]
		f := there[p.UID]
		if kept[p.ID] || f == nil {
			continue
		}
		var on []int
		for _, u := range f.texts("policies") {
			if id, ok := uids[u]; ok {
				on = append(on, id)
			}
		}
		if k := profileAt(c.Profiles, p.UID); h.ownSwitches && k >= 0 {
			on = nil
			for _, id := range c.Profiles[k].Policies {
				if has[id] {
					on = append(on, id)
				}
			}
		}
		p.Policies = on
		for u, id := range uids {
			if in := pols[u].fields("exits"); in.has(p.UID) {
				setExit(p, id, h.exitID(in.text(p.UID)))
			}
		}
	}
	// A router that went to a profile kept here is still the other one's there.
	// And here again, once no profile of this device has it.
	away, used, saved := set{}, set{}, set{}
	for _, p := range c.Profiles {
		for _, r := range p.Routers {
			used[r] = true
			if h.profiles[p.ID] {
				away[r] = true
			}
		}
	}
	for _, r := range c.Routers {
		saved[r.Key] = true
	}
	if len(away)+len(h.wasLent) > 0 {
		for i := range s.Profiles {
			p := &s.Profiles[i]
			f := there[p.UID]
			if f == nil {
				continue
			}
			old, now, lent := f.texts("routers"), setOf(p.Routers), setOf(h.wasLent[p.UID])
			gone := filter(old, func(r string) bool { return away[r] })
			known := setOf(old)
			p.Routers = append(
				filter(old, func(r string) bool { return now[r] || away[r] || lent[r] && !used[r] && saved[r] }),
				filter(p.Routers, func(r string) bool { return !known[r] })...)
			if len(gone) > 0 && !h.items[item(profiles, p.UID)] {
				if h.lent == nil {
					h.lent = map[string][]string{}
				}
				h.lent[p.UID] = sorted(setOf(gone))
			}
		}
	}
	// A router belongs to one profile.
	linked := set{}
	for i := range s.Profiles {
		s.Profiles[i].Routers = filter(s.Profiles[i].Routers, linked.insert)
	}
}

// exitID is this device's id for an exit of the document; "": it has none.
func (h *here) exitID(ref string) string {
	if ref == directID || ref == blockID {
		return ref
	}
	for _, e := range h.shared.Exits {
		if e.UID == ref && ref != "" {
			return e.ID
		}
	}
	return ""
}

// holdBack: policies on all devices that use something the others do not have,
// or would take more there. The others keep the version they have.
func (h *here) holdBack() {
	s, there := h.shared, ownItems(h.shared)
	was := map[int]config.Policy{}
	for _, p := range h.whole.Policies {
		if _, ok := was[p.ID]; !ok {
			was[p.ID] = p
		}
	}
	for _, p := range s.Policies {
		if w, ok := was[p.ID]; ok && p.From == nil && h.hasProblem(w, there) {
			h.policies[p.ID] = true
			if p.UID != "" {
				h.held[p.UID] = true
			}
		}
	}
	s.Policies = slices.DeleteFunc(s.Policies, func(p config.Policy) bool { return h.policies[p.ID] })
}

func (h *here) asks(name string) asksFor {
	a, ok := h.asked[name]
	if !ok {
		if h.asked == nil {
			h.asked = map[string]asksFor{}
		}
		a = asks(name)
		h.asked[name] = a
	}
	return a
}

// hasProblem: a policy that is on all devices cannot be shared as it is.
func (h *here) hasProblem(p config.Policy, there items) bool {
	return len(h.problems(p, func(i Item) bool { return there[i] })) > 0
}

// problems are why. there says what the other devices have.
func (h *here) problems(p config.Policy, there func(Item) bool) (out []Why) {
	c := h.whole
	if !keepsSomething(c) || policyIsHere(c, p) {
		return nil
	}
	q := withoutHere(p)
	uses := func(k kind, uid, id, name string) {
		if uid != "" && !there(item(k, uid)) {
			out = append(out, Why{Kind: WhyUses, Item: &Ref{kindNames[k], id}, Name: name})
		}
	}
	ways := set{q.Exit: true}
	for _, prof := range c.Profiles {
		if !prof.OnlyHere {
			ways[prof.Exits[p.ID]] = true
		}
	}
	for _, e := range c.Exits {
		if e.OnlyHere && ways[e.ID] {
			uses(exits, e.UID, e.ID, e.Name)
		}
	}
	for _, l := range c.RuleLists {
		if l.OnlyHere && l.From == nil && slices.Contains(q.Lists, l.Name) {
			uses(lists, l.Name, l.Name, l.Name)
		}
	}
	for _, l := range c.MITMLists {
		if l.OnlyHere && slices.Contains(q.MITMLists, l.Name) {
			uses(mitmLists, l.Name, l.Name, l.Name)
		}
	}
	for _, x := range c.Extensions {
		if u := match.ExtensionKey(x.Name); x.OnlyHere && x.From == nil && !there(item(extensions, u)) && h.asks(x.Name).uses(q) {
			uses(extensions, u, x.Name, x.Name)
		}
	}
	if w := broaderElsewhere(c, p); w != nil {
		out = append(out, *w)
	}
	return out
}

func (h *here) othersPolicies(stands func(Item, bool) bool) error {
	c, s := h.whole, h.shared
	ids := map[string]int{}
	for _, p := range c.Policies {
		if _, ok := ids[p.UID]; !ok {
			ids[p.UID] = p.ID
		}
	}
	// Also of one that comes from there: what profiles do with it does too.
	away := maps.Clone(h.policies)
	for i := range h.movedIn {
		if id, ok := ids[i.Name]; ok && i.kind() == policies {
			away[id] = true
		}
	}
	for i := range s.Profiles {
		dropPolicies(&s.Profiles[i], away)
	}
	next := h.takenIDs().policy + 1
	has, ahead := set{}, set{}
	for _, p := range s.Policies {
		has[p.UID] = true
	}
	there, added := byKey(h.local.Profiles, "uid"), false
	for _, f := range h.local.Policies {
		u := f.text("uid")
		id, isHere := ids[u]
		if u == "" || has[u] || !h.held[u] && !stands(item(policies, u), isHere) {
			ahead[u] = true
			continue
		}
		if !isHere {
			id = next
			next++
		}
		p, err := into[config.Policy](f.without("exit", "exits", "id"))
		if err != nil {
			return err
		}
		p.ID, p.Exit = id, h.exitID(f.text("exit"))
		// Its switches are this device's.
		if h.ownSwitches {
			i := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.ID == id })
			p.Enabled = i >= 0 && c.Policies[i].Enabled
		}
		s.Policies = slices.Insert(s.Policies, behind(s.Policies, ahead, policyUID), p)
		ahead[u] = true
		for k := range s.Profiles {
			prof := &s.Profiles[k]
			on := false
			if !h.ownSwitches {
				on = slices.Contains(there[prof.UID].texts("policies"), u)
			} else if i := profileAt(c.Profiles, prof.UID); i >= 0 {
				on = c.Profiles[i].Has(id)
			}
			if on {
				prof.Policies = append(slices.Clone(prof.Policies), id)
			}
			if in := f.fields("exits"); in.has(prof.UID) {
				setExit(prof, id, h.exitID(in.text(prof.UID)))
			}
		}
		added = true
	}
	if added {
		groupFolders(s)
	}
	return nil
}

// dropPolicies has the profile say nothing of these policies.
func dropPolicies(p *config.Profile, gone map[int]bool) {
	p.Policies = withoutIDs(p.Policies, gone)
	for id := range gone {
		setExit(p, id, "")
	}
}

func folderAt(all []config.Folder, name string) int {
	return slices.IndexFunc(all, func(f config.Folder) bool { return f.Name == name })
}

// placeSharedFolders: where folders without policies stand is counted in
// policies.
func (h *here) placeSharedFolders() {
	c, s, there := h.whole, h.shared, byKey(h.local.Folders, "name")
	for i := range s.Folders {
		f := &s.Folders[i]
		had := slices.ContainsFunc(c.Policies, func(p config.Policy) bool { return h.policies[p.ID] && isIn(c, p.Folder, f.Name) })
		if had && !slices.ContainsFunc(s.Policies, func(p config.Policy) bool { return isIn(s, p.Folder, f.Name) }) {
			if at, ok := there[f.Name]["at"].(int64); ok {
				f.At = config.Ptr(int(at))
			}
		} else if k := folderAt(c.Folders, f.Name); k >= 0 && c.Folders[k].At != nil && !h.folders[f.Name] {
			f.At = config.Ptr(placeBehind(s.Policies, h.above(c.Policies, *c.Folders[k].At)))
		}
	}
}

// above are the first policies but those kept here.
func (h *here) above(all []config.Policy, n int) map[int]bool {
	out := map[int]bool{}
	for _, p := range all[:min(max(n, 0), len(all))] {
		if !h.policies[p.ID] {
			out[p.ID] = true
		}
	}
	return out
}

func placeBehind(all []config.Policy, ahead map[int]bool) int {
	for i := len(all) - 1; i >= 0; i-- {
		if ahead[all[i].ID] {
			return i + 1
		}
	}
	return 0
}

// joined is what the round made of the settings, with what is kept here. moved
// are the folders, rule lists and MITM lists that got another name on another
// device: old to new.
func (h *here) joined(round *config.Config, moved map[kind]map[string]string, newID func() string) (*config.Config, error) {
	w := h.whole
	if !h.ownDNS && len(h.movedIn)+len(h.items)+len(h.held) == 0 && !slices.ContainsFunc(w.Policies, func(p config.Policy) bool { return p.RulesHere != nil }) {
		return round, nil
	}
	c := clone(round)
	h.leaveThere(c)
	h.settle(c)

	// Exits: this device's versions in their places.
	var own []config.Exit
	for _, e := range w.Exits {
		if h.exits[e.ID] {
			own = append(own, e)
		}
	}
	exitID := func(e config.Exit) string { return e.ID }
	c.Exits = inPlace(w.Exits, slices.DeleteFunc(c.Exits, func(e config.Exit) bool { return h.exits[e.ID] }), own, exitID)
	oneName(c.Exits, func(e *config.Exit) (string, *string) { return e.ID, &e.Name }, h.exits)

	var kept []config.Policy
	for _, p := range w.Policies {
		if h.policies[p.ID] {
			kept = append(kept, p)
		}
	}
	kept = append(kept, h.deleted(c, newID)...)
	keptIDs := map[int]bool{}
	for _, p := range kept {
		keptIDs[p.ID] = true
	}

	// Folders and lists, by their names.
	now := func(k kind, name string) string { return cmp.Or(moved[k][name], name) }
	folderName := func(f config.Folder) string { return f.Name }
	var ownFolders []config.Folder
	for _, f := range w.Folders {
		if h.folders[f.Name] {
			ownFolders = append(ownFolders, f)
		}
	}
	c.Folders = inPlace(w.Folders, slices.DeleteFunc(c.Folders, func(f config.Folder) bool { return h.folders[f.Name] }), ownFolders, folderName)
	there := func(name string) string {
		if n := now(folders, name); folderAt(c.Folders, n) >= 0 {
			return n
		}
		return ""
	}
	for i := range c.Folders {
		if f := &c.Folders[i]; h.folders[f.Name] && f.Parent != "" && !h.folders[f.Parent] {
			f.Parent = there(f.Parent)
		}
	}
	for i := range kept {
		p := &kept[i]
		if p.Folder != "" && !h.folders[p.Folder] {
			was := *p
			if p.Folder = there(p.Folder); p.Folder == "" && !w.FolderOn(was) {
				// It was off with its folder.
				h.off[p.ID] = true
			}
		}
		rename := func(all []string, k kind, own set) []string {
			out := slices.Clone(all)
			for i, n := range out {
				if !own[n] {
					out[i] = now(k, n)
				}
			}
			return out
		}
		names := map[string]string{}
		for i, n := range rename(p.Lists, lists, h.lists) {
			names[p.Lists[i]] = n
		}
		p.RenameLists(names)
		p.MITMLists = rename(p.MITMLists, mitmLists, h.mitmLists)
	}
	var ownLists []config.RuleList
	for _, l := range w.RuleLists {
		if l.From == nil && h.lists[l.Name] {
			ownLists = append(ownLists, l)
		}
	}
	c.RuleLists = inPlace(w.RuleLists, slices.DeleteFunc(c.RuleLists, func(l config.RuleList) bool { return l.From == nil && h.lists[l.Name] }), ownLists, func(l config.RuleList) string { return l.Name })
	var ownMITM []config.MITMList
	for _, l := range w.MITMLists {
		if h.mitmLists[l.Name] {
			ownMITM = append(ownMITM, l)
		}
	}
	c.MITMLists = inPlace(w.MITMLists, slices.DeleteFunc(c.MITMLists, func(l config.MITMList) bool { return h.mitmLists[l.Name] }), ownMITM, func(l config.MITMList) string { return l.Name })
	var ownExtensions []config.Extension
	for _, x := range w.Extensions {
		if x.From == nil && h.extensions[match.ExtensionKey(x.Name)] {
			ownExtensions = append(ownExtensions, x)
		}
	}
	c.Extensions = inPlace(w.Extensions, slices.DeleteFunc(c.Extensions, func(x config.Extension) bool { return x.From == nil && h.extensions[match.ExtensionKey(x.Name)] }),
		ownExtensions, func(x config.Extension) string { return match.ExtensionKey(x.Name) })
	h.stay(kept, c)
	if err := checkSize(c); err != nil {
		return nil, err
	}

	// Policies, each behind the one it follows.
	c.Policies = slices.DeleteFunc(c.Policies, func(p config.Policy) bool { return keptIDs[p.ID] })
	was := map[int]config.Policy{}
	for _, p := range w.Policies {
		if _, ok := was[p.ID]; !ok {
			was[p.ID] = p
		}
	}
	for i, p := range c.Policies {
		if old, ok := was[p.ID]; ok {
			c.Policies[i] = addingHere(p, old)
		}
	}
	h.setApart(c, newID)
	h.place(kept, c)
	h.keepLists(c, now)

	h.joinProfiles(c, keptIDs)
	if h.profiles[w.DefaultProfile] {
		c.DefaultProfile = w.DefaultProfile
	}
	if h.profiles[w.ProfilePick] {
		c.ProfilePick = w.ProfilePick
	}
	if h.ownDNS {
		c.BlockDoT, c.BlockDoH, c.DoHCanary, c.DNSLists, c.SniffSNI = w.BlockDoT, w.BlockDoH, w.DoHCanary, w.DNSLists, w.SniffSNI
	}
	h.placeFolders(c, round)
	groupFolders(c)
	h.askAgain(c, moved[mitmLists])
	blockUnled(c)
	return c, nil
}

// blockUnled: an exit without a way was in no use, here or there, until a
// policy of the other side came to use it. It blocks until the person chooses.
func blockUnled(c *config.Config) {
	used := set{}
	for _, p := range c.Policies {
		used[p.Exit] = true
	}
	for _, p := range c.Profiles {
		for _, e := range p.Exits {
			used[e] = true
		}
	}
	for i := range c.Exits {
		if e := &c.Exits[i]; used[e.ID] && kindOf(*e) == config.ExitTunnels && len(e.Tunnels)+len(e.Missing) == 0 {
			e.Missing = []config.Missing{{Kind: config.MissingChoice}}
		}
	}
}

// askAgain: the round compared with what the others had, not with what this
// device used. MITM rules that come with their version, or with a list that a
// policy kept here uses, wait for a yes too.
func (h *here) askAgain(c *config.Config, moved map[string]string) {
	w := h.whole
	old := map[string]*config.Policy{}
	for i := range w.Policies {
		if p := &w.Policies[i]; p.UID != "" && old[p.UID] == nil {
			old[p.UID] = p
		}
	}
	had := map[string]config.MITMList{}
	for _, l := range w.MITMLists {
		n := cmp.Or(moved[l.Name], l.Name)
		if _, ok := had[n]; !ok {
			had[n] = l
		}
	}
	fresh, open := set{}, set{}
	for _, l := range c.MITMLists {
		was, ok := had[l.Name]
		if ok && slices.Equal(was.Lines, l.Lines) {
			continue
		}
		fresh[l.Name] = true
		if ok && undecided(l, was) {
			open[l.Name] = true
		}
	}
	sites := set{}
	for _, l := range c.RuleLists {
		now, _ := listRules(c, l.Name)
		if then, ok := listRules(w, l.Name); !ok || !slices.Equal(now, then) {
			sites[l.Name] = true
		}
	}
	for i := range c.Policies {
		p := &c.Policies[i]
		was := old[p.UID]
		if p.From != nil || p.MITMHeld || p.UID == "" || !h.movedIn[item(policies, p.UID)] && !(was != nil && opensMoreHere(c, *p, w, *was)) && !intersects(p.MITMLists, fresh) && !intersects(p.Lists, sites) {
			continue
		}
		if (!w.MITM.AcceptIncoming || was != nil && was.MITMHeld || intersects(p.MITMLists, open)) && needsYes(c, *p, w, was) {
			p.MITMHeld = true
			*p = goingOn(c, *p, w, was)
		}
	}
}

// leaveThere: what the others put in a folder that is only here belongs to
// another one: the folder here is not theirs.
func (h *here) leaveThere(c *config.Config) {
	if len(h.folders) == 0 {
		return
	}
	had, mine := set{}, set{}
	for _, f := range h.whole.Folders {
		had[f.Name] = true
	}
	for _, p := range h.whole.Policies {
		mine[p.UID] = true
	}
	away := func(name string) bool {
		return slices.ContainsFunc(chain(c, name), func(f config.Folder) bool { return h.folders[f.Name] })
	}
	gone, below := map[int]bool{}, set{}
	for _, p := range c.Policies {
		if p.From == nil && p.UID != "" && !mine[p.UID] && away(p.Folder) {
			gone[p.ID] = true
			h.items[item(policies, p.UID)] = true
		}
	}
	for _, f := range c.Folders {
		if f.From == nil && !had[f.Name] && away(f.Name) {
			below[f.Name] = true
			h.items[item(folders, f.Name)] = true
		}
	}
	if len(gone)+len(below) == 0 {
		return
	}
	c.Policies = slices.DeleteFunc(c.Policies, func(p config.Policy) bool { return gone[p.ID] })
	// One that this device has stays in the nearest folder that it has.
	for i := range c.Policies {
		p := &c.Policies[i]
		if !below[p.Folder] {
			continue
		}
		up := chain(c, p.Folder)
		p.Folder = ""
		if k := slices.IndexFunc(up, func(f config.Folder) bool { return !below[f.Name] }); k >= 0 {
			p.Folder = up[k].Name
		}
	}
	c.Folders = slices.DeleteFunc(c.Folders, func(f config.Folder) bool { return below[f.Name] })
	for i := range c.Profiles {
		dropPolicies(&c.Profiles[i], gone)
	}
}

// settle: a thing that is kept here and that the round met for the first time
// has its number here.
func (h *here) settle(c *config.Config) {
	w := h.whole
	for _, e := range w.Exits {
		i := slices.IndexFunc(c.Exits, func(x config.Exit) bool { return e.UID != "" && x.UID == e.UID })
		if !h.exits[e.ID] || i < 0 || c.Exits[i].ID == e.ID {
			continue
		}
		old := c.Exits[i].ID
		c.Exits[i].ID = e.ID
		for k := range c.Policies {
			if c.Policies[k].Exit == old {
				c.Policies[k].Exit = e.ID
			}
		}
		for k := range c.Profiles {
			for policy, x := range c.Profiles[k].Exits {
				if x == old {
					setExit(&c.Profiles[k], policy, e.ID)
				}
			}
		}
	}
	for _, p := range w.Policies {
		i := slices.IndexFunc(c.Policies, func(x config.Policy) bool { return p.UID != "" && x.UID == p.UID })
		if !h.policies[p.ID] || i < 0 || c.Policies[i].ID == p.ID {
			continue
		}
		old := c.Policies[i].ID
		c.Policies[i].ID = p.ID
		for k := range c.Profiles {
			prof := &c.Profiles[k]
			prof.Policies = slices.Clone(prof.Policies)
			for j, id := range prof.Policies {
				if id == old {
					prof.Policies[j] = p.ID
				}
			}
			exit := prof.Exits[old]
			setExit(prof, old, "")
			setExit(prof, p.ID, exit)
		}
	}
	for _, p := range w.Profiles {
		i := profileAt(c.Profiles, p.UID)
		if !h.profiles[p.ID] || i < 0 || c.Profiles[i].ID == p.ID {
			continue
		}
		if c.DefaultProfile == c.Profiles[i].ID {
			c.DefaultProfile = p.ID
		}
		c.Profiles[i].ID = p.ID
	}
}

// inPlace is round with own in it, in the order of old as far as that goes.
func inPlace[T any, K comparable](old, round, own []T, key func(T) K) []T {
	if len(own) == 0 {
		return round
	}
	mine := map[K]T{}
	for _, x := range own {
		if _, ok := mine[key(x)]; !ok {
			mine[key(x)] = x
		}
	}
	ahead := map[K]bool{}
	for i, x := range old {
		m, ok := mine[key(x)]
		if !ok {
			ahead[key(x)] = true
			continue
		}
		// Right behind the nearest one that is still there.
		at := -1
		for j := i - 1; j >= 0 && at < 0; j-- {
			at = slices.IndexFunc(round, func(r T) bool { return key(r) == key(old[j]) })
		}
		if at++; at == 0 {
			if at = slices.IndexFunc(round, func(r T) bool { return !ahead[key(r)] }); at < 0 {
				at = len(round)
			}
		}
		round = slices.Insert(round, at, m)
		ahead[key(x)] = true
	}
	return round
}

// oneName: no two exits, or profiles, have one name. The one that is kept here
// gives way.
func oneName[T any, K comparable](all []T, get func(*T) (K, *string), mine map[K]bool) {
	names := set{}
	plain := func(s string) string { return strings.ToLower(trim(s)) }
	for i := range all {
		if k, n := get(&all[i]); !mine[k] {
			names[plain(*n)] = true
		}
	}
	for i := range all {
		k, name := get(&all[i])
		if !mine[k] {
			continue
		}
		old := *name
		for n := 2; !names.insert(plain(*name)); n++ {
			*name = fmt.Sprintf("%s %d", old, n)
		}
	}
}

// deleted are policies that another device deleted, with their lines of this
// device.
func (h *here) deleted(c *config.Config, newID func() string) []config.Policy {
	there := map[int]bool{}
	for _, p := range c.Policies {
		there[p.ID] = true
	}
	var out []config.Policy
	for _, p := range h.whole.Policies {
		r := rulesHere(p)
		if isNoRule(r) || h.policies[p.ID] || there[p.ID] {
			continue
		}
		q := h.onlyHere(p, r, p, newID)
		h.off[q.ID] = true
		h.notices = append(h.notices, Notice{Kind: RulesKept, Name: p.Name, Copy: q.Name})
		out = append(out, q)
	}
	return out
}

// onlyHere makes q a policy of this device alone, with only the lines r that p had
// here.
func (h *here) onlyHere(q config.Policy, r config.RulesHere, p config.Policy, newID func() string) config.Policy {
	q.UID, q.OnlyHere, q.RulesHere, q.Enabled = newID(), true, nil, false
	q.Name = p.Name + " (only here)"
	q.Domains, q.ASNs, q.CIDRs, q.ExcludeApps, q.MITM = linesOf(r.Domains), r.ASNs, r.CIDRs, r.ExcludeApps, r.MITM
	// Its sites were for these apps.
	q.Apps = p.Apps
	if len(r.Domains)+len(r.ASNs)+len(r.CIDRs) == 0 {
		q.Apps = r.Apps
	}
	q.Lists, q.MITMLists, q.Content, q.MITMAuto, q.AllTraffic, q.AllTrafficRules = nil, nil, nil, false, false, false
	useMITM(&q)
	h.items[item(policies, q.UID)] = true
	return q
}

// setApart: where another device changed a policy's rules to version 2, the lines
// of this device have no place among them. They go in a policy behind it, switched
// off.
func (h *here) setApart(c *config.Config, newID func() string) {
	next := 1
	for _, p := range slices.Concat(h.whole.Policies, c.Policies) {
		next = max(next, p.ID+1)
	}
	for _, p := range h.whole.Policies {
		r := rulesHere(p)
		i := slices.IndexFunc(c.Policies, func(q config.Policy) bool { return q.ID == p.ID })
		if i < 0 || !inHiss(c.Policies[i]) || countHere(fittingNew(c.Policies[i], p)) == countHere(r) {
			continue
		}
		q := h.onlyHere(c.Policies[i], r, p, newID)
		q.ID = next
		next++
		h.notices = append(h.notices, Notice{Kind: RulesApart, Name: p.Name, Copy: q.Name})
		c.Policies = slices.Insert(c.Policies, i+1, q)
	}
}

// keepLists: a policy that is only here and in version 1 goes on with a rule list
// as it was, when another device changed that to version 2.
func (h *here) keepLists(c *config.Config, now func(k kind, name string) string) {
	kept := map[string]string{}
	taken := set{}
	for _, l := range c.RuleLists {
		taken[l.Name] = true
	}
	old := func(name string) string {
		if i := ruleList(c.RuleLists, name); i < 0 || !config.IsHiss(c.RuleLists[i].Domains) {
			return name
		}
		i := slices.IndexFunc(h.whole.RuleLists, func(l config.RuleList) bool {
			return l.From == nil && now(lists, l.Name) == name && !config.IsHiss(l.Domains)
		})
		if i < 0 {
			return name
		}
		l := h.whole.RuleLists[i]
		l.Name, l.OnlyHere = freeName(name+" (only here)", taken, func(s string) string { return s }), true
		c.RuleLists = append(c.RuleLists, l)
		h.items[item(lists, l.Name)] = true
		h.notices = append(h.notices, Notice{Kind: ListKept, Name: name, Copy: l.Name})
		return l.Name
	}
	for i := range c.Policies {
		p := &c.Policies[i]
		if !h.policies[p.ID] || config.IsHiss(p.Domains) {
			continue
		}
		p.Lists = slices.Clone(p.Lists)
		for k, n := range p.Lists {
			if _, ok := kept[n]; !ok {
				kept[n] = old(n)
			}
			p.Lists[k] = kept[n]
		}
	}
}

// stay: what a policy of this device uses stays here when another device
// deletes it. Without it, the policy would take or do something else.
func (h *here) stay(kept []config.Policy, c *config.Config) {
	w := h.whole
	usedLists, usedMITM, usedExits := set{}, set{}, set{}
	for _, p := range kept {
		for _, l := range p.Lists {
			usedLists[l] = true
		}
		for _, l := range p.MITMLists {
			usedMITM[l] = true
		}
		usedExits[p.Exit] = true
		for _, prof := range w.Profiles {
			usedExits[prof.Exits[p.ID]] = true
		}
	}
	for _, n := range sorted(usedLists) {
		if i := ruleList(w.RuleLists, n); i >= 0 && ruleList(c.RuleLists, n) < 0 {
			l := w.RuleLists[i]
			l.OnlyHere = true
			c.RuleLists = append(c.RuleLists, l)
		}
	}
	for _, n := range sorted(usedMITM) {
		if i := mitmList(w.MITMLists, n); i >= 0 && mitmList(c.MITMLists, n) < 0 {
			l := w.MITMLists[i]
			l.OnlyHere = true
			c.MITMLists = append(c.MITMLists, l)
		}
	}
	for _, x := range w.Extensions {
		k := match.ExtensionKey(x.Name)
		if x.From != nil || slices.ContainsFunc(c.Extensions, func(x config.Extension) bool { return match.ExtensionKey(x.Name) == k }) || !slices.ContainsFunc(kept, asks(x.Name).uses) {
			continue
		}
		x.OnlyHere = true
		c.Extensions = append(c.Extensions, x)
	}
	there, gone := set{}, set{}
	for _, e := range c.Exits {
		there[e.ID] = true
	}
	for _, e := range w.Exits {
		if usedExits[e.ID] && !there[e.ID] {
			e.OnlyHere = true
			c.Exits = append(c.Exits, e)
			gone[e.ID] = true
		}
	}
	oneName(c.Exits, func(e *config.Exit) (string, *string) { return e.ID, &e.Name }, gone)
}

func (h *here) place(kept []config.Policy, c *config.Config) {
	mine := map[int]config.Policy{}
	for _, p := range kept {
		if _, ok := mine[p.ID]; !ok {
			mine[p.ID] = p
		}
	}
	takesAll := func(p config.Policy) bool { return p.AllTraffic && len(p.Apps) == 0 }
	at := func(id int) int {
		return slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.ID == id })
	}
	was, order := map[int]bool{}, h.whole.Policies
	for i, w := range order {
		if p, ok := mine[w.ID]; ok {
			if h.off[p.ID] {
				p.Enabled = false
			}
			to := 0
			for j := i - 1; j >= 0; j-- {
				if k := at(order[j].ID); k >= 0 {
					to = k + 1
					break
				}
			}
			// Not below one that takes everything, unless it was: it would do
			// nothing any more.
			if a := slices.IndexFunc(c.Policies[:to], func(p config.Policy) bool { return takesAll(p) && !was[p.ID] }); a >= 0 {
				// Above all of that one's folder.
				within, top := set{}, ""
				for _, f := range chain(c, p.Folder) {
					within[f.Name] = true
				}
				for _, f := range chain(c, c.Policies[a].Folder) {
					if !within[f.Name] {
						top = f.Name
					}
				}
				to = a
				if top != "" {
					if k := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return isIn(c, p.Folder, top) }); k >= 0 {
						to = k
					}
				}
			}
			c.Policies = slices.Insert(c.Policies, to, p)
		}
		if takesAll(w) {
			was[w.ID] = true
		}
	}
}

func (h *here) joinProfiles(c *config.Config, kept map[int]bool) {
	w := h.whole
	alive, ways := map[int]bool{}, set{directID: true, blockID: true}
	for _, p := range c.Policies {
		alive[p.ID] = true
	}
	for _, e := range c.Exits {
		ways[e.ID] = true
	}
	away, usual := set{}, usualPolicies(w)
	var own []config.Profile
	for _, p := range w.Profiles {
		if !h.profiles[p.ID] {
			continue
		}
		for _, r := range p.Routers {
			away[r] = true
		}
		var on []int
		for _, id := range p.Policies {
			if alive[id] && !h.off[id] {
				on = append(on, id)
			}
		}
		p.Policies = on
		for id, e := range p.Exits {
			if !alive[id] {
				setExit(&p, id, "")
			} else if !ways[e] {
				setExit(&p, id, blockID)
			}
		}
		own = append(own, p)
	}
	out := slices.DeleteFunc(c.Profiles, func(p config.Profile) bool { return h.profiles[p.ID] })
	for i := range out {
		p := &out[i]
		had, exits, isHere := usual, map[int]string(nil), false
		if k, ok := w.Profile(p.ID); ok {
			had, exits, isHere = k.Policies, k.Exits, true
		}
		on := map[int]bool{}
		for _, id := range p.Policies {
			if !kept[id] {
				on[id] = true
			}
		}
		var mine []int
		for _, id := range had {
			if kept[id] && !h.off[id] {
				on[id] = true
				mine = append(mine, id)
			}
		}
		var all []int
		old := map[int]bool{}
		if isHere {
			for _, id := range had {
				if on[id] {
					all = append(all, id)
					old[id] = true
				}
			}
		}
		for _, id := range slices.Concat(p.Policies, mine) {
			if on[id] && !old[id] {
				all = append(all, id)
			}
		}
		p.Policies = all
		for id := range kept {
			setExit(p, id, exits[id])
		}
		// A router that this device's profile has stays with it.
		p.Routers = filter(p.Routers, func(r string) bool { return !away[r] })
	}
	c.Profiles = inPlace(w.Profiles, out, own, func(p config.Profile) int { return p.ID })
	oneName(c.Profiles, func(p *config.Profile) (int, *string) { return p.ID, &p.Name }, h.profiles)
}

func (h *here) placeFolders(c, round *config.Config) {
	w := h.whole
	for i := range c.Folders {
		f := &c.Folders[i]
		r := folderAt(round.Folders, f.Name)
		if h.folders[f.Name] || r < 0 || round.Folders[r].At == nil {
			continue
		}
		at := *round.Folders[r].At
		if at <= 0 {
			f.At = config.Ptr(0)
			continue
		}
		ahead := h.above(round.Policies, at)
		// Where it was, when that is between the same two.
		if k := folderAt(w.Folders, f.Name); k >= 0 && w.Folders[k].At != nil && maps.Equal(h.above(c.Policies, *w.Folders[k].At), ahead) {
			f.At = w.Folders[k].At
		} else {
			f.At = config.Ptr(placeBehind(c.Policies, ahead))
		}
	}
}
