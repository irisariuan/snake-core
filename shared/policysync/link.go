package policysync

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// A Link makes what two groups of the person's devices share the same: those of
// Apple through iCloud (Cloud), the others through their home device (Home). It
// joins the two documents, not the settings of the device that does it. Where both
// have a history, any device may do it at any time, also without State. Where an
// older app took out the one of Cloud, only the device that did it last
// (History.By) may: from its State it gives Cloud a new one. Two that join in the
// very same moment can then still bring back what was removed, but lose nothing
// (TestLinksTogether).
//
// The caller puts Result.Home in its place first, if HomeChanged, then
// Result.Cloud, if CloudChanged, each only on top of what the link was given. It
// keeps Half in between and Done after both.
type Link struct {
	State LinkState
	// Cloud is what iCloud has, never nil. Home may be: nothing is there.
	Cloud, Home *Doc
	// Saved are the tunnels (their ids) in the vault of Cloud; nil: nobody
	// looked. Each group has a vault of its own, and no tunnel goes from one to
	// the other: the exits of iCloud do not even name those that are only at
	// the home device.
	Saved []string
	// Safe opens the vault of Home. Anew: if it cannot, the vault goes, and the
	// devices put their tunnels in a new one. An exit may wait on one of them until
	// the person chooses its tunnel again.
	Safe Safe
	Anew bool
	// Device is the name of this link in the histories, always the same with its
	// State and with no other. Line is that of the home device now
	// (synchome.Info).
	Device, Line string
	// NewID makes ids that nothing else has.
	NewID func() string
}

// LinkState is what the link keeps between two rounds. The caller begins with an
// empty one where the home device put back an earlier copy (synchome.Info.Line):
// a device may have written on from there, so the count alone does not say it.
type LinkState struct {
	// Base is what both had last; nil: they never met.
	Base *Doc `json:"base,omitempty"`
	// CloudAt and HomeAt are the versions of the two that go with it.
	CloudAt VersionOf `json:"cloud_at"`
	HomeAt  VersionOf `json:"home_at"`
	// Counted is the highest number that this link gave a change. It stays also
	// where the caller begins with an empty one.
	Counted int64 `json:"counted,omitempty"`
}

// VersionOf names one version of a document.
type VersionOf struct {
	ID    string `json:"id"`
	Count int64  `json:"count"`
}

// Version of the document.
func (d *Doc) Version() VersionOf { return VersionOf{d.ID, d.Count} }

// follows: the document goes on from the version.
func (d *Doc) follows(v VersionOf) bool { return d != nil && d.ID == v.ID && d.Count >= v.Count }

// isBefore: it is an earlier copy of the document that was at the version.
func (d *Doc) isBefore(v VersionOf) bool { return d != nil && d.ID == v.ID && d.Count < v.Count }

// Linked is what comes of a Link.
type Linked struct {
	// Cloud and Home are what the two should have now.
	Cloud, Home               *Doc
	CloudChanged, HomeChanged bool
	// Notices are about what both groups changed: iCloud's version is used, and
	// the home device's is the copy.
	Notices []Notice
	// Half is to keep once Home is in its place, and Done once Cloud is too.
	Half, Done LinkState
}

// atHome is, in the exits of iCloud's document, for all devices of the home
// device (ownTunnels): they have a tunnel there that is not in iCloud.
const atHome = "home"

// ErrNoSaved: the app does not say which tunnels are in iCloud.
var ErrNoSaved = errors.New("the app could not say which tunnels are saved in iCloud")

// ErrTunnelsClosed: the vault of the home device cannot be opened (Link.Anew).
var ErrTunnelsClosed = errors.New("the tunnels at the home device cannot be opened")

// Do changes nothing that it is given.
func (in Link) Do() (*Linked, error) {
	base := in.State.Base.upgraded()
	if !in.Cloud.follows(in.State.CloudAt) || !in.Home.follows(in.State.HomeAt) {
		// Begun anew, or an old copy put back: they never met, so nothing that
		// is not there was deleted.
		base = nil
	}
	home := in.Home
	if home == nil {
		home = &Doc{Format: Format}
	}
	if v := in.Cloud.Vault; v != nil && !v.isRemoved() && in.Saved == nil {
		return nil, ErrNoSaved
	}
	// iCloud's gets one again after an older app took it out: other links wait for it.
	told := in.Cloud.History != nil
	cloud, moved := in.Cloud.clone(), home.Moved
	in.Cloud, home = cloud, home.clone()
	// What goes on from an earlier copy is new to the other one, all of it.
	if h := home.History; in.Home.isBefore(in.State.HomeAt) || h != nil && h.Line != "" && h.Line != in.Line {
		home.History, base = nil, nil
	}
	if in.Cloud.isBefore(in.State.CloudAt) {
		cloud.History = nil
	}
	if base != nil && base.History == nil {
		base = base.clone()
		base.adopt(nil, change{}, in.NewID)
	}
	name := cmp.Or(in.Device, in.NewID())
	by, alone := name, home.History == nil || home.History.By == "" || home.History.By == name
	if home.History == nil {
		by = in.NewID() // it does not say how far this link had counted
	}
	// Each of the three is a writer: none of them knows what the others did.
	change := func(by string) change {
		c := nextOf(by, cloud.History, home.History, base.clone().History)
		c.n = max(c.n, in.State.Counted+1)
		return c
	}
	ofCloud, ofHome, c := change(by+" cloud"), change(by+" home"), change(by)
	cloud.adopt(base, ofCloud, in.NewID)
	home.adopt(base, ofHome, in.NewID)
	ofHome.n++
	had := base
	base = common(home, cloud, had, alone)
	home, moves, err := home.withTunnelsOf(in.Cloud, base)
	if err != nil {
		return nil, err
	}
	only, names, err := in.onlyAtHome(home, moves)
	if err != nil {
		if !in.Anew {
			return nil, fmt.Errorf("%w: %w", ErrTunnelsClosed, err)
		}
		// The document still says which ones those are.
		only, names, home.Vault = set{}, nil, nil
		for _, ref := range sorted(home.Tunnels) {
			if _, ok := in.Cloud.Tunnels[ref]; !ok && !slices.Contains(in.Saved, ref) {
				only[ref], names = true, append(names, home.Tunnels[ref].Name)
			}
		}
	}
	mine := home.withView(only, in.Cloud, ofHome)
	twins := mine.twins(in.Cloud, base)
	if home, err = renameIDs(home, twins); err != nil {
		return nil, err
	}
	if mine, err = renameIDs(mine, twins); err != nil {
		return nil, err
	}
	maps.Copy(moves, twins)
	base = common(mine, in.Cloud, had, alone)
	hidden := mine.hideNames(names, in.Cloud, base)
	m := Merge{Base: base, Mine: mine, Theirs: in.Cloud, Home: home.DefaultProfile, NewID: in.NewID}.Do()
	if err := checkExtensions(m.Doc); err != nil {
		return nil, err
	}
	if told {
		m.Doc.History = m.Doc.stamped(c, in.Cloud, mine)
	} else {
		// iCloud's is only what this link made of it: another one has others.
		m.Doc.History = m.Doc.stamped(c, mine, in.Cloud)
	}
	out := &Linked{Notices: m.Notices}
	of := func(was *Doc) *Doc {
		d := m.Doc.clone()
		d.Moved = nil
		d.settle()
		if was != nil {
			d.ID, d.Count = was.ID, was.Count
		}
		d.ID = cmp.Or(d.ID, in.NewID())
		return d
	}
	out.Cloud, out.Home = of(in.Cloud), of(in.Home)
	next := func(d, was *Doc, last VersionOf, always bool) bool {
		if was.isBefore(last) {
			// Under its id a device that slept would take what the copy lacks for
			// deleted.
			d.ID, d.Count = in.NewID(), last.Count
		} else if !always && d.same(was) && d.History.same(was.History) {
			return false
		}
		if d.Count++; d.Count > mostCounted {
			d.ID, d.Count = in.NewID(), 1
		}
		return true
	}
	// The two may have changed at once what an exit shares.
	out.Cloud = out.Cloud.without(only)
	used := out.Cloud.usedTunnels()
	maps.DeleteFunc(out.Cloud.Tunnels, func(ref string, _ Tunnel) bool { return only[ref] && !used[ref] })
	out.Home.with(only, home)
	for _, e := range out.Home.Exits {
		if name, ok := hidden[e.text("uid")]; ok {
			e["name"] = name
		}
	}
	out.Cloud.Vault, out.Home.Vault = in.Cloud.Vault, home.Vault
	out.Cloud.Elsewhere, out.Home.Elsewhere = nil, nil
	if v := in.Cloud.Vault; v != nil && !v.isRemoved() && len(in.Saved) > 0 {
		out.Home.Elsewhere = sorted(setOf(in.Saved))
	}
	out.Home.Moved = out.Home.stillMoved(moved, moves)
	out.Cloud.History, out.Home.History = out.Cloud.stamped(c, m.Doc), out.Home.stamped(c, m.Doc, home)
	for _, h := range []*History{out.Cloud.History, out.Home.History} {
		// Both know of all that is in either.
		for _, o := range []*History{out.Cloud.History, out.Home.History} {
			for by, n := range o.Seen {
				h.Seen[by] = max(h.Seen[by], n)
			}
		}
		h.Line = ""
	}
	out.Home.History.Line, out.Home.History.By, out.Cloud.History.By = in.Line, name, ""
	out.CloudChanged = next(out.Cloud, in.Cloud, in.State.CloudAt, !told)
	// Who joins next should know that what it remembers is older.
	other := out.CloudChanged && in.Home != nil && in.Home.History != nil && in.Home.History.By != name
	out.HomeChanged = next(out.Home, in.Home, in.State.HomeAt, other)
	// What is at home now comes from what iCloud had.
	out.Half = LinkState{Base: in.Cloud.bare(), CloudAt: in.Cloud.Version(), HomeAt: out.Home.Version()}
	if in.Cloud.isBefore(in.State.CloudAt) {
		out.Half.CloudAt = in.State.CloudAt // still to be known, if Cloud does not arrive
	}
	out.Done = LinkState{Base: out.Cloud.bare(), CloudAt: out.Cloud.Version(), HomeAt: out.Home.Version()}
	out.Half.Counted = max(ofCloud.n, ofHome.n, c.n)
	out.Done.Counted = out.Half.Counted
	return out, nil
}

// bare is the document with only what a merge needs.
func (d *Doc) bare() *Doc {
	c := *d
	c.ID, c.Count, c.Vault, c.Elsewhere, c.Moved = "", 0, nil, nil, nil
	return &c
}

// checkExtensions: the devices would refuse more.
func checkExtensions(d *Doc) error {
	size := 0
	for _, x := range d.Extensions {
		size += len(x.text("code"))
	}
	return extensionsFit(len(d.Extensions), size)
}

// onlyAtHome are the tunnels in the home device's vault that are not in
// iCloud's, and their names. The vault gets the new ids too.
func (in Link) onlyAtHome(home *Doc, moves map[string]string) (refs set, names []string, err error) {
	if home.Vault == nil || home.Vault.isRemoved() {
		return set{}, nil, nil
	}
	if in.Safe == nil {
		return nil, nil, ErrNoKey
	}
	data, err := in.Safe.Open(*home.Vault)
	if err != nil {
		return nil, nil, err
	}
	v, err := readVault(data)
	if err != nil {
		return nil, nil, err
	}
	now, err := renameIDs(*v, moves)
	if err != nil {
		return nil, nil, err
	}
	if !now.same(v) {
		s, err := in.Safe.Seal(now.data(), home.Vault.Key)
		if err != nil {
			return nil, nil, err
		}
		home.Vault = &s
	}
	refs = setOf(sorted(now.Tunnels))
	for _, ref := range in.Saved {
		delete(refs, ref)
	}
	for ref := range refs {
		names = append(names, now.Tunnels[ref].text("name"))
	}
	return refs, names, nil
}

// hideNames: an exit is called after its tunnels until the person names it. Where
// that would say to iCloud what a tunnel at home is called, the exit has the name
// from there, or none. It returns the names (by uid) that the home device keeps:
// not those that iCloud has another one for since.
func (d *Doc) hideNames(names []string, cloud, base *Doc) map[string]string {
	known := set{}
	for _, t := range cloud.Tunnels {
		known[nameKey(t.Name)] = true
	}
	secret := filter(names, func(n string) bool { return !known[nameKey(n)] })
	if len(secret) == 0 {
		return nil
	}
	hidden := map[string]string{}
	there, was := byKey(cloud.Exits, "uid"), byKey(base.clone().Exits, "uid")
	for _, e := range d.Exits {
		uid, name := e.text("uid"), e.text("name")
		theirs := there[uid].text("name")
		if e.share() == ShareAll || name == "" || name == theirs || !isNamed(name, secret, false) {
			continue
		}
		if theirs == "" || theirs == was[uid].text("name") {
			hidden[uid] = name
		}
		if theirs == "" {
			delete(e, "name")
		} else {
			e["name"] = theirs
		}
	}
	return hidden
}

// without is the document for iCloud: the exits do not name the tunnels, but say
// that somebody uses one of their own. An exit that shares its whole list goes on
// naming them.
func (d *Doc) without(tunnels set) *Doc {
	out := d.clone()
	for _, e := range out.Exits {
		had := e.texts("tunnels")
		left := filter(had, func(ref string) bool { return !tunnels[ref] })
		if e.share() != ShareAll && len(left) < len(had) {
			e.put("tunnels", list(left))
			e.put(ownTunnels, list(sorted(setOf(e.texts(ownTunnels), []string{atHome}))))
		}
	}
	return out
}

// withView is without, with a history for what iCloud is told of the exits: which
// of their tunnels it hears of changes also when nobody changed the exit, such as
// when a tunnel is saved in iCloud too. Where iCloud says something else and the
// home device knows of that word already, it is the change c.
func (d *Doc) withView(tunnels set, cloud *Doc, c change) *Doc {
	out, there := d.without(tunnels), byKey(cloud.Exits, "uid")
	h := d.History.clone()
	news := func(p string) { h.at[p], h.Seen[c.by] = c, c.n }
	for _, e := range out.Exits {
		uid := e.text("uid")
		t := there[uid]
		list := part(partKinds[exits], uid, "tunnels")
		if t != nil && e["tunnels"] != nil && !same(e["tunnels"], t["tunnels"]) {
			word := cloud.History.gone[list]
			if t["tunnels"] != nil {
				word = cloud.History.of(list)
			}
			if word.n == 0 || h.knows(word) {
				news(list)
			}
		}
		if slices.Contains(e.texts(ownTunnels), atHome) {
			// Since the exit has them, or iCloud lost the word though the exit
			// shares as before.
			p := part(partKinds[exits], uid, ownTunnels, atHome)
			h.at[p] = d.History.of(list)
			if t != nil && t.share() == ShareSaved && !slices.Contains(t.texts(ownTunnels), atHome) {
				news(p)
			}
		}
	}
	out.History = h
	return out
}

// with undoes without: each tunnel is where home had it.
func (d *Doc) with(tunnels set, home *Doc) {
	was := byKey(home.Exits, "uid")
	for _, e := range d.Exits {
		if own := e.texts(ownTunnels); slices.Contains(own, atHome) {
			left := filter(own, func(x string) bool { return x != atHome })
			if len(left) == 0 && e.share() != ShareSaved && len(e.texts("tunnels")) == 0 {
				left = []string{someone} // so that it goes on blocking without one
			}
			e.put(ownTunnels, list(left))
		}
		if e.share() == ShareSaved && was[e.text("uid")].share() == ShareSaved {
			e.put("tunnels", list(joinedTunnels(e.texts("tunnels"), was[e.text("uid")].texts("tunnels"), func(ref string) bool { return tunnels[ref] })))
		}
	}
	for ref := range d.usedTunnels() {
		if t, ok := home.Tunnels[ref]; ok && tunnels[ref] {
			d.Tunnels[ref] = t
		}
	}
}

// withTunnelsOf is the document of the home device with the ids that the other
// one has for the same tunnels, and which ids those were: what both groups have,
// each for itself, is there once.
func (d *Doc) withTunnelsOf(cloud, base *Doc) (*Doc, map[string]string, error) {
	moves := map[string]string{}
	type thing struct{ kind, name string }
	places := func(d *Doc) map[thing][]string {
		out := map[thing][]string{}
		for _, ref := range sorted(d.Tunnels) {
			t := d.Tunnels[ref]
			k := thing{t.Type, nameKey(t.Name)}
			out[k] = append(out[k], ref)
		}
		return out
	}
	there, before := places(cloud), base.clone().Tunnels
	for k, refs := range places(d) {
		to := there[k]
		if len(refs) != 1 || len(to) != 1 || refs[0] == to[0] {
			continue // the same already, or nobody can tell which
		}
		_, old := before[refs[0]]
		_, was := before[to[0]]
		_, both := d.Tunnels[to[0]]
		_, also := cloud.Tunnels[refs[0]]
		if !old && !was && !both && !also {
			moves[refs[0]] = to[0]
		}
	}
	bare := *d
	bare.Moved, bare.Elsewhere = nil, nil // what those say is no thing
	d, err := renameIDs(&bare, moves)
	return d, moves, err
}

// twins are the ids of the other one for the policies, profiles and exits that
// both groups made.
func (d *Doc) twins(cloud, base *Doc) map[string]string {
	exits := byKey(d.Exits, "uid")
	return Twins(base, d, cloud, true, func(uid string, tunnels []string) bool {
		return slices.Equal(exits[uid].texts("tunnels"), tunnels)
	})
}

// stillMoved is Moved with more moves, but only to what is in the document.
func (d *Doc) stillMoved(was, moves map[string]string) map[string]string {
	out := maps.Clone(moves)
	for old, id := range was {
		out[old] = cmp.Or(moves[id], id)
	}
	known := setOf(keys(d.Policies, "uid"), keys(d.Profiles, "uid"), keys(d.Exits, "uid"), sorted(d.Tunnels))
	maps.DeleteFunc(out, func(old, id string) bool { return !known[id] || known[old] })
	if len(out) == 0 {
		return nil
	}
	return out
}

// leastID is how long an id is at least that may be replaced: a random one, that
// is nowhere by chance.
const leastID = 16

// renameIDs is v with other ids, wherever they are in it. One that has both the
// old and the new one keeps them.
func renameIDs[T any](v T, moves map[string]string) (T, error) {
	if len(moves) == 0 {
		return v, nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return v, err
	}
	changed := false
	for _, old := range sorted(moves) {
		if len(old) < leastID {
			continue
		}
		from, err1 := json.Marshal(old)
		to, err2 := json.Marshal(moves[old])
		if err := cmp.Or(err1, err2); err != nil {
			return v, err
		}
		if bytes.Contains(data, from) && !bytes.Contains(data, to) {
			data, changed = bytes.ReplaceAll(data, from, to), true
		}
	}
	if !changed {
		return v, nil
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return v, err
	}
	return out, nil
}

// IsFor: cloud is the document that s was made with, so it arrived.
func (s LinkState) IsFor(cloud *Doc) bool {
	return s.Base != nil && cloud.Version() == s.CloudAt && cloud.bare().same(s.Base)
}
