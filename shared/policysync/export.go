package policysync

import (
	"cmp"
	"math"
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
)

// export is this device's settings in the words of the document.
type export struct {
	config *config.Config
	state  *State
	// theirs is what the document holds, and there how that looks in this
	// device's settings.
	theirs, there *Doc
	now           *Doc
	links         map[string]string
	tunnels       map[string]Tunnel
	mine          set // this device's tunnels
	brought       fromRouters
	own           *own
	// shares are the exits (uids) for which the person chose since what is
	// shared.
	shares map[string]Share
	// wereNamed are names of tunnels in the document before the round.
	wereNamed []string
	newID     func() string
}

// doc is what this device wants the document to be: the last one, with what
// was changed here since.
func (e *export) doc() *Doc {
	base := e.state.Base.clone()
	before := &Doc{}
	// Routers that were saved here at the last round and were forgotten since.
	var forgotten []string
	if e.state.Local != nil {
		forgotten = filter(sorted(e.state.Local.Routers), func(r string) bool { _, ok := e.now.Routers[r]; return !ok })
		if e.state.Base != nil {
			before = e.state.Local.forgetting(forgotten).clone()
		}
	}
	e.renameFolders(before, base)
	d := &Doc{Format: Format}
	for k := range kinds {
		*d.list(k) = e.things(k, *before.list(k), *base.list(k))
	}
	for _, k := range []kind{policies, profiles} {
		ordered(*d.list(k), keys(*before.list(k), "uid"), keys(*e.now.list(k), "uid"), keys(*base.list(k), "uid"))
	}
	e.share(d.Exits, base.Exits)
	d.Global = e.theirs.Global
	if e.now.DNS.same(e.there.DNS) {
		d.DNS = e.theirs.DNS
	} else {
		d.DNS = e.thing(e.now.DNS, before.DNS, base.DNS, exits, "")
	}
	if len(d.DNS) == 0 {
		d.DNS = nil
	}
	d.DefaultProfile = e.now.DefaultProfile
	if e.now.DefaultProfile == before.DefaultProfile || e.brought.profiles[e.config.DefaultProfile] {
		d.DefaultProfile = base.DefaultProfile
	}
	d.Tunnels = map[string]Tunnel{}
	var named []string
	for ref := range d.usedTunnels() {
		if t, ok := e.tunnels[ref]; ok {
			d.Tunnels[ref] = t
			named = append(named, t.Name)
		}
	}
	e.nameExits(d.Exits, base.Exits, named)
	routers := base.Routers
	if routers == nil {
		routers = map[string]string{}
	}
	for _, r := range e.config.Routers {
		if _, ok := routers[r.Key]; !ok {
			routers[r.Key] = r.Name
		}
	}
	d.Routers = map[string]string{}
	for r := range d.usedRouters() {
		if n, ok := routers[r]; ok {
			d.Routers[r] = n
		}
	}
	return d
}

// nameExits: an exit is called after its tunnels until the person names it.
// While the document does not name such a tunnel, nor does it name the exit:
// each device has its own name for it then.
func (e *export) nameExits(all, base []Fields, named []string) {
	here, was, there := byKey(e.now.Exits, "uid"), byKey(base, "uid"), byKey(e.theirs.Exits, "uid")
	known := set{}
	for _, n := range named {
		known[nameKey(n)] = true
	}
	hidden := func(n string) bool { return !known[nameKey(n)] }
	var secret []string
	for _, t := range e.config.Tunnels {
		if hidden(t.Name) {
			secret = append(secret, t.Name)
		}
	}
	gone := filter(e.wereNamed, hidden)
	for _, f := range all {
		u := f.text("uid")
		if here[u] == nil || !here[u].has("name") {
			continue
		}
		name := here[u].text("name")
		if f.has("name") && f.text("name") == name {
			fresh := !same(was[u]["name"], name) && !same(there[u]["name"], name)
			if fresh && isNamed(name, secret, false) || isNamed(name, gone, false) {
				delete(f, "name")
			}
		} else if !f.has("name") && isNamed(name, named, true) {
			f["name"] = name
		}
	}
}

// share writes down what the person chose since to share of the exits.
func (e *export) share(all, base []Fields) {
	old, now := byKey(base, "uid"), byKey(e.now.Exits, "uid")
	for _, f := range all {
		u := f.text("uid")
		chosen, ok := e.shares[u]
		if !ok {
			continue
		}
		f.setShare(chosen)
		// More is shared: this device's choice is everyone's, and the others
		// say anew what they have besides. While this one waits for a tunnel,
		// so do they.
		if f.sharesMore(old[u]) {
			left := filter(f.texts(ownTunnels), func(d string) bool { return d == e.own.device })
			if len(left) == 0 && now[u].waits() && len(f.texts("tunnels")) == 0 {
				left = []string{someone}
			}
			f.put(ownTunnels, list(left))
		}
	}
}

// renameFolders gives folders renamed here their new name in what they were, so
// that the rest of them is no change.
func (e *export) renameFolders(before, base *Doc) {
	names := e.now.renamed(folders, before)
	for _, old := range sorted(names) {
		if base.rename(folders, old, names[old]) {
			before.rename(folders, old, names[old])
		}
	}
}

// things are those here now, and those of the document that this device has
// from a router under the same name.
func (e *export) things(k kind, before, base []Fields) []Fields {
	key := k.key()
	now, theirs := *e.now.list(k), *e.theirs.list(k)
	was, doc, here := byKey(before, key), byKey(base, key), byKey(now, key)
	there, seen := byKey(theirs, key), byKey(*e.there.list(k), key)
	hidden := func(name string) bool {
		switch k {
		case folders:
			return e.brought.folders[name]
		case lists:
			return e.brought.lists[name]
		case exits:
			// One that led to a router forgotten here is no word about it.
			return e.state.Local != nil && find(e.state.Local.Exits, key, name) >= 0 && was[name] == nil
		}
		return false
	}
	make := func(n Fields, name string, w, b Fields) Fields {
		// Just as the others have it, also after a round that this device could
		// not write down. An exit without a name there got this device's: a new
		// one is a word.
		var f Fields
		if t := there[name]; t != nil && n.same(seen[name]) && (k != exits || t.has("name") || same(n["name"], was[name]["name"])) {
			f = t
		} else {
			f = e.thing(n, w, b, k, name)
		}
		if k != exits {
			return f
		}
		uses := slices.ContainsFunc(n.texts("tunnels"), func(t string) bool { return e.mine[t] && e.own.has(t, name) })
		return e.own.marked(f, name, uses, n.waits())
	}
	var out []Fields
	for _, b := range base {
		if !b.has(key) {
			continue
		}
		name := b.text(key)
		if n := here[name]; n != nil {
			out = append(out, make(n, name, was[name], b))
		} else if hidden(name) {
			out = append(out, b)
		}
	}
	for _, n := range now {
		if name := n.text(key); n.has(key) && doc[name] == nil {
			out = append(out, make(n, name, nil, nil))
		}
	}
	return out
}

// ordered puts them in the document's order, unless it was changed here.
func ordered(all []Fields, before, now, base []string) {
	order, _ := mergedOrder(before, now, base)
	rank := ranks(order)
	at := func(f Fields) int {
		if r, ok := rank[f.text("uid")]; ok {
			return r
		}
		return math.MaxInt
	}
	slices.SortStableFunc(all, func(a, b Fields) int { return cmp.Compare(at(a), at(b)) })
}

// thing is made part by part: what is as it was stays as the document has it.
func (e *export) thing(now, was, base Fields, k kind, name string) Fields {
	n, w, out := unitsOf(now), unitsOf(was), unitsOf(base)
	for _, part := range sorted(setOf(sorted(n), sorted(w))) {
		if part == "tunnels" || part == "missing" || same(n[part], w[part]) {
			continue
		}
		if part == "routers" || part == "policies" {
			has := setOf(now.texts(part))
			gone := setOf(filter(was.texts(part), func(x string) bool { return !has[x] }))
			out.put(part, changedSet(base.texts(part), now.texts(part), gone))
		} else {
			out.put(part, n[part])
		}
	}
	if k == exits && name != "" {
		out.put("tunnels", e.refs(now, was, base, name))
	}
	return out.fields()
}

// refs are the tunnels of an exit that the document names: those that are saved
// for all devices, or all where it shares them all.
func (e *export) refs(now, was, base Fields, exit string) any {
	if e.own.alone[exit] {
		return nil
	}
	if e.own.joined[exit] {
		return base["tunnels"]
	}
	old, named := base.texts("tunnels"), set{}
	for _, ref := range old {
		if id := e.links[ref]; id != "" {
			named[id] = true
		}
	}
	// One of its own that stands for one of the document as well is both.
	here := filter(now.texts("tunnels"), func(t string) bool { return e.mine[t] && (named[t] || !e.own.has(t, exit)) })
	lacks, had := now.missingTunnels(), was.texts("tunnels")
	// One saved for all since was there, but not for the others.
	if slices.Equal(here, filter(had, func(t string) bool { return e.mine[t] && named[t] })) && slices.Equal(lacks, was.missingTunnels()) {
		return base["tunnels"]
	}
	var out []string
	for _, id := range here {
		// Several of the document's tunnels can be the same one here.
		refs := filter(old, func(r string) bool { return e.links[r] == id && !slices.Contains(out, r) })
		if len(refs) == 0 {
			refs = []string{e.ref(id)}
		}
		out = append(out, refs...)
	}
	// A tunnel deleted here, or never here, is still the exit's on the other
	// devices: it keeps its place.
	for _, r := range filter(old, func(r string) bool {
		id := e.links[r]
		return !slices.Contains(out, r) && (slices.Contains(lacks, r) || id != "" && slices.Contains(had, id) && !e.mine[id])
	}) {
		at := 0
		for i := slices.Index(old, r) - 1; i >= 0; i-- {
			if k := slices.Index(out, old[i]); k >= 0 {
				at = k + 1
				break
			}
		}
		out = slices.Insert(out, at, r)
	}
	for _, r := range lacks {
		if _, ok := e.tunnels[r]; ok && !slices.Contains(out, r) && e.own.names(r, exit) {
			out = append(out, r)
		}
	}
	return list(out)
}

// ref is the document's id of a tunnel of this device, made when it has none.
func (e *export) ref(id string) string {
	mine := filter(sorted(e.links), func(r string) bool { return e.links[r] == id })
	i := slices.IndexFunc(mine, func(r string) bool { return e.state.Vault != nil && e.state.Vault.Shared[r] == id })
	if i < 0 {
		i = slices.IndexFunc(mine, func(r string) bool { _, ok := e.theirs.Tunnels[r]; return ok })
	}
	if i < 0 && len(mine) > 0 {
		i = 0
	}
	var ref string
	if i >= 0 {
		ref = mine[i]
	} else {
		ref = e.newID()
	}
	e.links[ref] = id
	if _, ok := e.tunnels[ref]; !ok {
		if k := slices.IndexFunc(e.config.Tunnels, func(t config.Tunnel) bool { return t.ID == id }); k >= 0 {
			e.tunnels[ref] = Tunnel{e.config.Tunnels[k].Name, e.config.Tunnels[k].Type}
		}
	}
	return ref
}
