package policysync

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/match"
)

// Notice is something the person should know: two devices changed the same
// thing while they did not hear of each other. The apps have the words.
type Notice struct {
	Kind NoticeKind `json:"kind"`
	Name string     `json:"name,omitempty"`
	// Copy is the name of the other version.
	Copy string `json:"copy,omitempty"`
	// Names are the policies of ArrivedOff.
	Names []string `json:"names,omitempty"`
}

type NoticeKind string

const (
	// Both versions are there: this device's, switched off, under Copy.
	PolicyTwice    NoticeKind = "policy_twice"
	ListTwice      NoticeKind = "list_twice"
	ExtensionTwice NoticeKind = "extension_twice"
	// The other device's settings are used.
	FolderClash   NoticeKind = "folder"
	ExitClash     NoticeKind = "exit"
	DefaultsClash NoticeKind = "defaults"
	// The other device's order is used.
	OrderClash NoticeKind = "order"
	// Another device deleted the default profile of this one.
	DefaultProfileDeleted NoticeKind = "default_profile_deleted"
	// The other device's way to connect is used.
	TunnelClash NoticeKind = "tunnel"
	// The devices have different ones under this name.
	TunnelApart NoticeKind = "tunnel_apart"
	// Another device took all tunnels out, so this one shares none any more. A
	// Round does not say it, but who sees it (Doc.TunnelsRemoved).
	TunnelsRemoved NoticeKind = "tunnels_removed"
	// Another device deleted a policy that had rules of this device: they are
	// kept as Copy, switched off.
	RulesKept NoticeKind = "rules_kept"
	// Another device changed the rules of a policy to version 2 (Hiss). Those that
	// this device had added to them are kept as Copy, switched off.
	RulesApart NoticeKind = "rules_apart"
	// Another device changed a rule list to version 2, and a policy in version 1
	// uses it: that one goes on with the list as it was, kept as Copy.
	ListKept NoticeKind = "list_kept"
	// On elsewhere, but this device does not sync that.
	ArrivedOff NoticeKind = "arrived_off"
)

// Merge joins what this device changed and what the others changed since Base.
type Merge struct {
	// Base is what both had last; nil: they never met.
	Base         *Doc
	Mine, Theirs *Doc
	// On are policies (uids) that are on here, though the document may not say
	// so.
	On []string
	// Runs are the policies that are on here in each profile (its uid), where
	// this device does not sync that.
	Runs map[string][]string
	// Home is this device's default profile (its uid).
	Home string
	// NewID makes the uid of another version of a policy. It has to be there.
	NewID func() string
}

// Merged is what comes of it.
type Merged struct {
	// Doc has neither a vault nor an id: those are not joined here.
	Doc     *Doc
	Notices []Notice
	// Copies are the uids of policies that were made as another version, and
	// of which.
	Copies map[string]string
}

type merger struct {
	base, mine, theirs *Doc
	on                 set
	runs               map[string]set
	home               string
	newID              func() string
	direct             set            // exits that let traffic out as it is
	wrote              map[string]set // the profiles in which a device wrote down a policy's exit
	notices            []Notice
	copies             map[string]string
}

// Do changes none of the documents.
func (in Merge) Do() Merged {
	m := &merger{base: in.Base.clone(), mine: in.Mine.clone(), theirs: in.Theirs.clone(), on: setOf(in.On), runs: map[string]set{}, home: in.Home, newID: in.NewID, wrote: map[string]set{}, copies: map[string]string{}}
	for p, on := range in.Runs {
		m.runs[p] = setOf(on)
	}
	m.direct = m.mine.directExits()
	maps.Copy(m.direct, m.theirs.directExits())
	for _, k := range []kind{folders, lists, mitmLists} {
		here, there := m.mine.renamed(k, m.base), m.theirs.renamed(k, m.base)
		for _, old := range sorted(here) {
			if _, ok := there[old]; !ok && m.theirs.rename(k, old, here[old]) {
				m.base.rename(k, old, here[old])
			}
		}
		for _, old := range sorted(there) {
			if _, ok := here[old]; !ok && m.mine.rename(k, old, there[old]) {
				m.base.rename(k, old, there[old])
			}
		}
	}
	m.spellAlike()
	m.placeExits()
	return Merged{Doc: m.doc(), Notices: m.notices, Copies: m.copies}
}

func (m *merger) say(k NoticeKind, name, copy string) {
	m.notices = append(m.notices, Notice{Kind: k, Name: name, Copy: copy})
}

// placeExits writes down which exit a policy has in each profile where it is
// on, also when that is its own one: another device that changes the policy's
// exit knows nothing of a profile where it was not on. settleExits takes out
// again what says nothing.
func (m *merger) placeExits() {
	type profile struct {
		uid      string
		policies set
	}
	on := func(d *Doc) (out []profile) {
		for _, p := range d.Profiles {
			out = append(out, profile{p.text("uid"), setOf(p.texts("policies"))})
		}
		return out
	}
	// add puts in entries that are not there yet.
	add := func(to, from Fields) {
		for k, v := range from {
			if _, ok := to[k]; !ok {
				to[k] = v
			}
		}
	}
	own := func(f Fields, uid string, in []profile) Fields {
		out := Fields{}
		if exit := f["exit"]; exit != nil {
			for _, p := range in {
				if p.policies[uid] {
					out[p.uid] = exit
				}
			}
		}
		return out
	}
	write := func(d *Doc, more func(uid string, f Fields) Fields) {
		for _, f := range d.Policies {
			all := Fields{}
			add(all, f.fields("exits"))
			add(all, more(f.text("uid"), f))
			f.put("exits", all)
		}
	}
	for _, d := range []*Doc{m.mine, m.theirs} {
		for _, f := range d.Policies {
			u := f.text("uid")
			if m.wrote[u] == nil {
				m.wrote[u] = set{}
			}
			for p := range f.fields("exits") {
				m.wrote[u][p] = true
			}
		}
	}
	was, old := on(m.base), map[string]Fields{}
	for u, f := range byKey(m.base.Policies, "uid") {
		old[u] = maps.Clone(f)
	}
	// Sent out directly by another device, which did not know that they are on
	// here in a profile. Any other new exit counts there too.
	there, opened := byKey(m.theirs.Policies, "uid"), set{}
	for _, f := range m.mine.Policies {
		if t := there[f.text("uid")]; !m.direct[f.text("exit")] && t.has("exit") && m.direct[t.text("exit")] {
			opened[f.text("uid")] = true
		}
	}
	for _, d := range []*Doc{m.mine, m.theirs} {
		in, known := on(d), set{}
		for _, p := range in {
			known[p.uid] = true
			for u := range m.runs[p.uid] {
				if d == m.mine && opened[u] {
					p.policies[u] = true
				}
			}
		}
		write(d, func(uid string, f Fields) Fields {
			out := own(f, uid, in)
			b := old[uid]
			if b == nil {
				return out
			}
			// Switched off or deleted there is no word about its exit.
			said := b.fields("exits")
			for p, exit := range own(b, uid, was) {
				if _, ok := said[p]; !ok {
					add(out, Fields{p: exit})
				}
			}
			for p, exit := range said {
				if !known[p] {
					add(out, Fields{p: exit})
				}
			}
			return out
		})
	}
	write(m.base, func(uid string, f Fields) Fields { return own(f, uid, was) })
}

// spellAlike: "Work" and "work" are one extension, so all three write a name
// the same way: the way that is new, or else the others'.
func (m *merger) spellAlike() {
	was, use := extensionNames(m.base), extensionNames(m.mine)
	for k, t := range extensionNames(m.theirs) {
		if _, ok := use[k]; !ok || was[k] != t {
			use[k] = t
		}
	}
	for _, d := range []*Doc{m.base, m.mine, m.theirs} {
		for _, f := range d.Extensions {
			if n := use[match.ExtensionKey(f.text("name"))]; n != "" {
				f["name"] = n
			}
		}
	}
}

func (m *merger) doc() *Doc {
	d := &Doc{Format: Format, Global: Fields{}, Tunnels: map[string]Tunnel{}, Routers: map[string]string{}}
	d.Policies = m.policies()
	d.Exits = m.items(exits, func(used, _ Fields) {
		name := used.text("name")
		if !used.has("name") {
			name = "Exit"
		}
		m.say(ExitClash, name, "")
	})
	d.Lists = m.lists(lists)
	d.MITMLists = m.lists(mitmLists)
	d.Extensions = m.extensions()
	d.Folders = m.items(folders, func(used, _ Fields) { m.say(FolderClash, used.text("name"), "") })
	global := m.item(m.base.Global, m.mine.Global, m.theirs.Global)
	d.Global = global.fields
	mine, theirs := m.mine.DNS.without(), m.theirs.DNS.without()
	saferDNS(m.base.DNS, mine, theirs)
	dns := m.item(m.base.DNS, mine, theirs)
	if len(dns.fields) > 0 {
		d.DNS = dns.fields
	}
	if global.clash || dns.clash {
		m.say(DefaultsClash, "", "")
	}
	d.Profiles = m.profiles(d.Policies)
	switch b, mine, theirs := m.base.DefaultProfile, m.mine.DefaultProfile, m.theirs.DefaultProfile; {
	case mine == b:
		d.DefaultProfile = theirs
	case theirs == b:
		d.DefaultProfile = mine
	default:
		d.DefaultProfile = cmp.Or(theirs, mine)
	}
	if find(d.Profiles, "uid", d.DefaultProfile) < 0 {
		d.DefaultProfile = ""
	}
	for _, p := range d.Policies {
		if names, ok := config.UsedLists(p.texts("domains")); ok {
			p.put("lists", list(names))
		}
	}
	m.revive(d)
	m.settleVersions(d)
	m.settleExits(d)
	m.arrange(d)
	tunnels, routers := d.usedTunnels(), d.usedRouters()
	for _, from := range []*Doc{m.mine, m.theirs} {
		for k, t := range from.Tunnels {
			if tunnels[k] {
				d.Tunnels[k] = t
			}
		}
		for k, n := range from.Routers {
			if routers[k] {
				d.Routers[k] = n
			}
		}
	}
	return d
}

// settleVersions: a policy in version 1 cannot read a list that another device
// changed to version 2, so it goes on with the list as it was.
func (m *merger) settleVersions(d *Doc) {
	kept := map[string]string{}
	taken := setOf(keys(d.Lists, "name"))
	for i := range d.Policies {
		p := &d.Policies[i]
		if config.IsHiss(p.texts("domains")) {
			continue
		}
		used := p.texts("lists")
		for k, name := range used {
			if _, ok := kept[name]; !ok {
				kept[name] = m.oldList(d, name, taken)
			}
			used[k] = kept[name]
		}
		p.put("lists", list(used))
	}
}

// oldList is the name of the list `name` in version 1, which is added where there
// is none. The same name: it is in version 1, or never was.
func (m *merger) oldList(d *Doc, name string, taken set) string {
	i := find(d.Lists, "name", name)
	if i < 0 || !config.IsHiss(d.Lists[i].texts("domains")) {
		return name
	}
	for _, from := range []*Doc{m.theirs, m.mine, m.base} {
		k := find(from.Lists, "name", name)
		if k < 0 || config.IsHiss(from.Lists[k].texts("domains")) {
			continue
		}
		old := maps.Clone(from.Lists[k])
		for _, l := range d.Lists {
			if l.without("name").same(old.without("name")) {
				return l.text("name")
			}
		}
		old["name"] = freeName(name+" (version 1)", taken, func(s string) string { return s })
		d.Lists = append(d.Lists, old)
		m.say(ListKept, name, old.text("name"))
		return old.text("name")
	}
	return name
}

// saferDNS: where both devices changed what is blocked, "always" holds.
func saferDNS(base, a, b Fields) {
	for _, k := range []string{"block_dot", "block_doh"} {
		if !same(a[k], base[k]) && !same(b[k], base[k]) && (a[k] == "always" || b[k] == "always") {
			a[k], b[k] = "always", "always"
		}
	}
}

type mergedItem struct {
	fields Fields
	// mine is the same with this device's word where both changed something.
	mine  Fields
	clash bool
}

// light: where a clash of these is no loss, the other device's word is used.
var light = set{"at": true, "name": true, "folder": true, "parent": true}

func (m *merger) item(base, mine, theirs Fields) mergedItem {
	b, n, t := unitsOf(base), unitsOf(mine), unitsOf(theirs)
	parts := set{}
	for _, u := range []units{b, n, t} {
		for k := range u {
			parts[k] = true
		}
	}
	out, own, clash := units{}, units{}, false
	put := func(k string, used, here any) {
		out.put(k, used)
		own.put(k, here)
	}
	for k := range parts {
		switch {
		case k == ownTunnels:
			v := mergedOwn(base, mine, theirs)
			put(k, v, v)
		case same(n[k], t[k]) || same(n[k], b[k]):
			put(k, t[k], t[k])
		case same(t[k], b[k]):
			put(k, n[k], n[k])
		case k == "kill_switch":
			// The safe one of the two.
			put(k, true, true)
		default:
			put(k, t[k], n[k])
			clash = clash || !light[k]
		}
	}
	// Each change was right for the policy it was made in: a policy one device
	// sent out directly must not take what the other added to it. Not by what
	// only placeExits wrote down.
	wrote := m.wrote[mine.text("uid")]
	var about []string
	for k := range parts {
		profile, inProfile := strings.CutPrefix(k, "exits/")
		if slices.Contains(takes, k) || isPlace(k) && (!inProfile || wrote[profile]) {
			about = append(about, k)
		}
	}
	apart := func(parts []string, x, y units) bool {
		return slices.ContainsFunc(parts, func(k string) bool { return !same(x[k], b[k]) && !same(x[k], y[k]) })
	}
	// Nor do the rules of one version fit what the other device added in the
	// other one, such as an address, a MITM rule or a rule list.
	if rules := slices.Concat(takes, opens); n.form() != t.form() && apart(rules, n, t) && apart(rules, t, n) {
		for _, k := range rules {
			put(k, t[k], n[k])
		}
		clash = true
	}
	// The MITM tab goes with the version of the rules that is taken.
	if n.inHiss() != t.inHiss() {
		about = append(about, opens...)
	}
	if apart(about, n, t) && apart(about, t, n) && (out.goesDirect(m.direct) || out.usesTags()) {
		for _, k := range about {
			// An exit given to it here in a profile that says nothing of one
			// there stays, unless that is what lets the traffic out.
			exit, _ := n[k].(string)
			if strings.HasPrefix(k, "exits/") && t[k] == nil && b[k] == nil && !m.direct[exit] {
				continue
			}
			put(k, t[k], n[k])
		}
		clash = true
	}
	return mergedItem{out.fields(), own.fields(), clash}
}

// mergedOwn: each device speaks for itself.
func mergedOwn(base, mine, theirs Fields) any {
	was, now, there := base.texts(ownTunnels), mine.texts(ownTunnels), theirs.texts(ownTunnels)
	all := setOf(there)
	for _, d := range now {
		if !slices.Contains(was, d) {
			all[d] = true
		}
	}
	for _, d := range was {
		if !slices.Contains(now, d) {
			delete(all, d)
		}
	}
	if theirs.share() == base.share() && mine.sharesMore(base) {
		// The others say anew what they have besides.
		all = setOf(now)
	} else if len(all) == 0 && len(now) > 0 && len(there) > 0 {
		// Each took out its own and still counted on the other one's: nobody
		// said that the traffic may go another way.
		all[someone] = true
	}
	return list(sorted(all))
}

// items are those of a list. One deleted on one side and changed on the other
// stays. clash gets this device's version of one that both changed.
func (m *merger) items(k kind, clash func(used, mine Fields)) []Fields {
	key := k.key()
	base, mine, theirs := *m.base.list(k), *m.mine.list(k), *m.theirs.list(k)
	b, n, t := byKey(base, key), byKey(mine, key), byKey(theirs, key)
	order, _ := mergedOrder(keys(base, key), keys(mine, key), keys(theirs, key))
	var out []Fields
	for _, name := range order {
		here, there := n[name], t[name]
		if here != nil && there != nil {
			r := m.item(b[name], here, there)
			if r.clash {
				clash(r.fields, r.mine)
			}
			out = append(out, r.fields)
			continue
		}
		one := here
		if one == nil {
			one = there
		}
		if was := b[name]; was == nil || !was.without(ownTunnels).same(one.without(ownTunnels)) {
			out = append(out, maps.Clone(one))
		}
	}
	return out
}

// other is the name of the version of this device.
func other(name string) string { return name + " (other version)" }

func (m *merger) policies() []Fields {
	copies := map[string]Fields{}
	out := m.items(policies, func(used, mine Fields) {
		name, copy := used.text("name"), maps.Clone(mine)
		copy["name"], copy["uid"], copy["enabled"] = other(name), m.newID(), false
		copies[used.text("uid")] = copy
		m.copies[copy.text("uid")] = used.text("uid")
		m.say(PolicyTwice, name, other(name))
	})
	for _, uid := range sorted(copies) {
		if i := find(out, "uid", uid); i >= 0 {
			out = slices.Insert(out, i+1, copies[uid])
		}
	}
	if _, clash := mergedOrder(keys(m.base.Policies, "uid"), keys(m.mine.Policies, "uid"), keys(m.theirs.Policies, "uid")); clash {
		m.say(OrderClash, "", "")
	}
	return out
}

func (m *merger) lists(k kind) []Fields {
	var copies []Fields
	names := setOf(keys(*m.mine.list(k), "name"), keys(*m.theirs.list(k), "name"))
	out := m.items(k, func(used, mine Fields) {
		name, copy := used.text("name"), maps.Clone(mine)
		free := freeName(other(name), names, func(s string) string { return s })
		copy["name"] = free
		if k == mitmLists {
			// Only one of the two goes on following the address.
			delete(copy, "source")
		}
		copies = append(copies, copy)
		m.say(ListTwice, name, free)
	})
	return append(out, copies...)
}

func (m *merger) extensions() []Fields {
	var copies []Fields
	names := set{}
	for _, d := range []*Doc{m.mine, m.theirs} {
		for k := range extensionNames(d) {
			names[k] = true
		}
	}
	out := m.items(extensions, func(used, mine Fields) {
		// A name in rules has no spaces, and at most 64 bytes.
		name, copy := used.text("name"), maps.Clone(mine)
		free := ""
		for n := 2; free == "" || !names.insert(match.ExtensionKey(free)); n++ {
			end := fmt.Sprintf("-%d", n)
			free = shorter(name, 64-len(end)) + end
		}
		copy["name"] = free
		copies = append(copies, copy)
		m.say(ExtensionTwice, name, free)
	})
	return append(out, copies...)
}

// shorter cuts a text to at most n bytes, and no letter from its accents.
func shorter(s string, n int) string {
	for len(s) > n {
		r, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
		for unicode.Is(unicode.M, r) && s != "" {
			r, size = utf8.DecodeLastRuneInString(s)
			s = s[:len(s)-size]
		}
	}
	return s
}

// settleExits: every exit that a policy names is there, also one that was
// deleted while the other device began to use it, and no two have one name.
// A profile that is gone has none.
func (m *merger) settleExits(d *Doc) {
	in := map[string]set{}
	for _, p := range d.Profiles {
		in[p.text("uid")] = setOf(p.texts("policies"))
	}
	for _, p := range d.Policies {
		uid := p.text("uid")
		if of := m.copies[uid]; of != "" {
			uid = of
		}
		left := Fields{}
		for profile, ref := range p.fields("exits") {
			on, ok := in[profile]
			// Where it is off, only what a device had written down.
			if ok && !same(ref, p["exit"]) && (on[uid] || m.runs[profile][uid] || m.wrote[uid][profile]) {
				left[profile] = ref
			}
		}
		p.put("exits", left)
		for _, ref := range p.exitsNamed() {
			if ref != directID && ref != blockID && find(d.Exits, "uid", ref) < 0 {
				if had := m.had(exits, ref); had != nil {
					d.Exits = append(d.Exits, had)
				}
			}
		}
	}
	// The others' go first.
	names, there := set{}, setOf(keys(m.theirs.Exits, "uid"))
	for _, first := range []bool{true, false} {
		for _, e := range d.Exits {
			if _, ok := e["name"]; ok && there[e.text("uid")] == first {
				e["name"] = freeName(e.text("name"), names, nameKey)
			}
		}
	}
}

// had is a thing that is not in the new document, as one of the old ones had
// it.
func (m *merger) had(k kind, name string) Fields {
	for _, d := range []*Doc{m.theirs, m.mine, m.base} {
		if i := find(*d.list(k), k.key(), name); i >= 0 {
			return maps.Clone((*d.list(k))[i])
		}
	}
	return nil
}

func (m *merger) profiles(policies []Fields) []Fields {
	all := keys(policies, "uid")
	alive := setOf(all)
	// What is gone with a policy is no change of the profile.
	here := func(d *Doc) map[string]Fields {
		out := map[string]Fields{}
		for u, p := range byKey(d.Profiles, "uid") {
			p = maps.Clone(p)
			p.put("policies", list(filter(p.texts("policies"), func(x string) bool { return alive[x] })))
			out[u] = p
		}
		return out
	}
	b, n, t := here(m.base), here(m.mine), here(m.theirs)
	mineHas, theirsHas, baseHas := setOf(keys(m.mine.Policies, "uid")), setOf(keys(m.theirs.Policies, "uid")), setOf(keys(m.base.Policies, "uid"))
	order, _ := mergedOrder(keys(m.base.Profiles, "uid"), keys(m.mine.Profiles, "uid"), keys(m.theirs.Profiles, "uid"))
	var out []Fields
	for _, u := range order {
		mp, tp, was := n[u], t[u], b[u]
		if mp == nil || tp == nil {
			one, has, other := mp, mineHas, set(nil)
			if one == nil {
				one, has = tp, theirsHas
			}
			if one == nil || was != nil && one.same(was) {
				continue
			}
			if was == nil {
				// A profile and a policy that never met: the policy goes on doing
				// what it did where it was made, as far as this device knows:
				// theirs has only the last default chosen.
				if mp != nil {
					other = m.theirs.running(m.theirs.DefaultProfile)
				} else {
					other = m.mine.running(m.home)
				}
				on := setOf(one.texts("policies"))
				for x := range other {
					if !has[x] && !baseHas[x] {
						on[x] = true
					}
				}
				one.put("policies", list(filter(all, func(x string) bool { return on[x] })))
			}
			out = append(out, one)
			continue
		}
		p := m.item(was, mp, tp).fields
		wasRouters, routers := was.texts("routers"), mp.texts("routers")
		p.put("routers", changedSet(tp.texts("routers"),
			filter(routers, func(r string) bool { return !slices.Contains(wasRouters, r) }),
			setOf(filter(wasRouters, func(r string) bool { return !slices.Contains(routers, r) }))))
		// Switched off means taken out by a device that has the policy: one that
		// deleted it said nothing about its switch.
		old, on, there := setOf(was.texts("policies")), setOf(mp.texts("policies")), setOf(tp.texts("policies"))
		p.put("policies", list(filter(all, func(x string) bool {
			if old[x] {
				return !(mineHas[x] && !on[x]) && !(theirsHas[x] && !there[x])
			}
			return on[x] || there[x]
		})))
		out = append(out, p)
	}
	// A router belongs to one profile, and a name to one: theirs first.
	names, linked := set{}, set{}
	for _, first := range []bool{true, false} {
		for i, p := range out {
			tp := t[p.text("uid")]
			if (tp != nil) != first {
				continue
			}
			theirs := tp.texts("routers")
			p.put("routers", list(filter(p.texts("routers"), func(r string) bool {
				if !slices.Contains(theirs, r) {
					for j, o := range out {
						if j != i && slices.Contains(t[o.text("uid")].texts("routers"), r) && slices.Contains(o.texts("routers"), r) {
							return false
						}
					}
				}
				return linked.insert(r)
			})))
			p["name"] = freeName(p.text("name"), names, nameKey)
		}
	}
	return out
}

// revive: folders and lists that a policy (or a folder) still names were
// deleted on one side while the other began to use them. They stay.
func (m *merger) revive(d *Doc) {
	var add func(k kind, name string)
	add = func(k kind, name string) {
		if name == "" || find(*d.list(k), "name", name) >= 0 {
			return
		}
		had := m.had(k, name)
		if had == nil {
			had = Fields{"name": name}
		}
		*d.list(k) = append(*d.list(k), had)
		add(folders, had.text("parent"))
	}
	for _, f := range slices.Clone(d.Folders) {
		add(folders, f.text("parent"))
	}
	for _, p := range d.Policies {
		add(folders, p.text("folder"))
		for _, k := range []kind{lists, mitmLists} {
			for _, l := range p.texts(k.field()) {
				add(k, l)
			}
		}
	}
	// An extension can be deleted while rules name it, so it comes back only
	// when no rule did where it was deleted.
	for _, old := range m.base.Extensions {
		name := old.text("name")
		if find(d.Extensions, "name", name) >= 0 {
			continue
		}
		a := asks(name)
		if a.in(d) && !slices.ContainsFunc([]*Doc{m.mine, m.theirs}, func(o *Doc) bool { return find(o.Extensions, "name", name) < 0 && a.in(o) }) {
			d.Extensions = append(d.Extensions, old)
		}
	}
	// Two folders that each device put into the other one.
	for _, f := range d.Folders {
		seen := set{f.text("name"): true}
		for next := f.text("parent"); ; {
			i := find(d.Folders, "name", next)
			if i < 0 {
				break
			}
			if !seen.insert(next) {
				delete(f, "parent")
				break
			}
			next = d.Folders[i].text("parent")
		}
	}
}

// arrange puts no policy below one that takes everything, unless a device had
// it there: it would do nothing any more. Folders keep their policies
// together, so it goes above the whole folder of that one.
func (m *merger) arrange(d *Doc) {
	inFolder, uids, fields := byKey(d.Folders, "name"), keys(d.Policies, "uid"), byKey(d.Policies, "uid")
	// paths are the folders that each is in, outermost first, then itself.
	paths := map[string][]string{}
	for u, p := range fields {
		var up []string
		for n := p.text("folder"); inFolder[n] != nil && !slices.Contains(up, "f"+n); n = inFolder[n].text("parent") {
			up = append(up, "f"+n)
		}
		slices.Reverse(up)
		paths[u] = append(up, "p"+u)
	}
	var inOrder []config.Folder
	for _, f := range d.Folders {
		inOrder = append(inOrder, config.Folder{Name: f.text("name"), Parent: f.text("parent")})
	}
	tree := treeOf(inOrder)
	in := map[string]int{}
	for u, p := range fields {
		in[u] = tree.place(p.text("folder"))
	}
	grouped := func(order []string) []string {
		places := make([]int, len(order))
		for i, u := range order {
			places[i] = in[u]
		}
		out := make([]string, len(order))
		for i, p := range tree.show(places).policies {
			out[i] = order[p]
		}
		return out
	}
	both := []*Doc{m.mine, m.theirs}
	var places []map[string]int
	var took []set
	known := set{}
	// on: one that is off everywhere hid nothing.
	on := maps.Clone(m.on)
	for _, d := range both {
		place := ranks(keys(d.Policies, "uid"))
		places = append(places, place)
		t := set{}
		for _, p := range d.Policies {
			known[p.text("uid")] = true
			if p.takesAll() {
				t[p.text("uid")] = true
			}
		}
		took = append(took, t)
		maps.Copy(on, d.running(d.DefaultProfile))
		for _, p := range d.Profiles {
			maps.Copy(on, setOf(p.texts("policies")))
		}
	}
	// Not a copy that is made now: it is off.
	all := set{}
	for _, p := range d.Policies {
		if u := p.text("uid"); p.takesAll() && known[u] {
			all[u] = true
		}
	}
	// wasBelow: a device had it below one that took everything there.
	wasBelow := func(e, a string) bool {
		for i, p := range places {
			x, okA := p[a]
			y, okE := p[e]
			if took[i][a] && okA && okE && y > x {
				return true
			}
		}
		return false
	}
	order := grouped(uids)
	for _, a := range filter(order, func(u string) bool { return all[u] }) {
		i := slices.Index(order, a)
		below := setOf(order[i+1:])
		sunk := filter(order[i+1:], func(u string) bool { return known[u] && !all[u] && !wasBelow(u, a) })
		isSunk, high := setOf(sunk), paths[a]
		for _, e := range sunk {
			low, shared := paths[e], 0
			for shared < min(len(high), len(low)) && high[shared] == low[shared] {
				shared++
			}
			top := high[:min(shared+1, len(high))]
			lifted := filter(order, func(u string) bool { return u != e })
			at := slices.IndexFunc(lifted, func(u string) bool {
				return len(paths[u]) >= len(top) && slices.Equal(paths[u][:len(top)], top)
			})
			lifted = grouped(slices.Insert(lifted, max(at, 0), e))
			// Not over another one for all that it was below.
			after := setOf(order[slices.Index(order, e):])
			if slices.ContainsFunc(lifted[slices.Index(lifted, e):], func(u string) bool { return all[u] && !after[u] && on[u] && wasBelow(e, u) }) {
				continue
			}
			// Its folder comes along, with policies that a device had below on
			// purpose. Worth it only when they all went direct.
			if slices.ContainsFunc(lifted[:slices.Index(lifted, a)], func(u string) bool { return below[u] && !isSunk[u] }) {
				if !unitsOf(fields[a]).goesDirect(m.direct) {
					continue
				}
				if !slices.ContainsFunc(m.notices, func(n Notice) bool { return n.Kind == OrderClash }) {
					m.say(OrderClash, "", "")
				}
			}
			order = lifted
		}
	}
	rank := ranks(order)
	slices.SortStableFunc(d.Policies, func(a, b Fields) int { return cmp.Compare(rank[a.text("uid")], rank[b.text("uid")]) })
}

// freeName is the name, or it with the first free number.
func freeName(name string, taken set, key func(string) string) string {
	out := name
	for n := 2; !taken.insert(key(out)); n++ {
		out = fmt.Sprintf("%s %d", name, n)
	}
	return out
}
