package policysync

import (
	"bytes"
	"cmp"
	"encoding/json"
	"maps"
	"slices"
)

// A Link makes what two groups of the person's devices share the same: those of
// Apple through iCloud (Cloud), the others through their home device (Home). One
// device does it for all. It joins the two documents, not its own settings: each
// change has only one way to a device, so nothing comes back that was deleted.
//
// The caller puts Result.Home in its place first, if HomeChanged, then
// Result.Cloud, if CloudChanged, each only on top of what the link was given. It
// keeps Half in between and Done after both.
type Link struct {
	State LinkState
	// Cloud is what iCloud has, never nil. Home may be: nothing is there.
	Cloud, Home *Doc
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

// inICloud is the key of a vault that is only in iCloud.
const inICloud = "icloud"

// closed stands for the vault of iCloud at the home device, which has was. The
// tunnels in it stay in iCloud, also encrypted: the devices only need to know that
// there are some, so that they leave the names of those in the exits.
func closed(vault, was *Sealed) *Sealed {
	switch {
	case vault == nil && was.isRemoved():
		return was // the devices there would say it again and again
	case vault == nil, vault.isRemoved():
		return vault
	}
	return &Sealed{Key: inICloud, Data: []byte{}}
}

// Do changes nothing that it is given.
func (in Link) Do() (*Linked, error) {
	base := in.State.Base
	if !in.Cloud.follows(in.State.CloudAt) || !in.Home.follows(in.State.HomeAt) {
		// Begun anew, or an old copy put back: they never met, so nothing that
		// is not there was deleted.
		base = nil
	}
	home := in.Home
	if home == nil {
		home = &Doc{Format: Format}
	}
	moved := home.Moved
	home, moves, err := home.like(in.Cloud, base)
	if err != nil {
		return nil, err
	}
	m := Merge{Base: base, Mine: home, Theirs: in.Cloud, Home: home.DefaultProfile, NewID: in.NewID}.Do()
	if err := checkExtensions(m.Doc); err != nil {
		return nil, err
	}
	out := &Linked{Notices: m.Notices}
	of := func(was *Doc) *Doc {
		d := m.Doc.clone()
		d.Format, d.Moved = Format, nil
		if was != nil {
			d.ID, d.Count = was.ID, was.Count
		}
		d.ID = cmp.Or(d.ID, in.NewID())
		return d
	}
	next := func(d, was *Doc, last VersionOf) bool {
		if was.isBefore(last) {
			// Under its id a device that slept would take what the copy lacks for
			// deleted.
			d.ID, d.Count = in.NewID(), last.Count
		} else if d.same(was) {
			return false
		}
		if d.Count++; d.Count > mostCounted {
			d.ID, d.Count = in.NewID(), 1
		}
		return true
	}
	out.Cloud, out.Home = of(in.Cloud), of(in.Home)
	out.Cloud.Vault, out.Home.Vault = in.Cloud.Vault, closed(in.Cloud.Vault, home.Vault)
	out.Home.Moved = out.Home.stillMoved(moved, moves)
	out.CloudChanged, out.HomeChanged = next(out.Cloud, in.Cloud, in.State.CloudAt), next(out.Home, in.Home, in.State.HomeAt)
	// What is at home now comes from what iCloud had.
	out.Half = LinkState{Base: in.Cloud.bare(), CloudAt: in.Cloud.Version(), HomeAt: out.Home.Version()}
	if in.Cloud.isBefore(in.State.CloudAt) {
		out.Half.CloudAt = in.State.CloudAt // still to be known, if Cloud does not arrive
	}
	out.Done = LinkState{Base: out.Cloud.bare(), CloudAt: out.Cloud.Version(), HomeAt: out.Home.Version()}
	return out, nil
}

// bare is the document with only what a merge needs.
func (d *Doc) bare() *Doc {
	c := *d
	c.ID, c.Count, c.Vault, c.Moved = "", 0, nil, nil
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

// like is the document of the home device with the ids that the other one has
// for the same things, and which ids those were: what both groups made, each for
// itself, is there once.
func (d *Doc) like(cloud, base *Doc) (*Doc, map[string]string, error) {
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
	bare.Moved = nil // what those say is no thing
	d, err := renameIDs(&bare, moves)
	if err != nil {
		return nil, nil, err
	}
	exits := byKey(d.Exits, "uid")
	twins := Twins(base, d, cloud, true, func(uid string, tunnels []string) bool {
		return slices.Equal(exits[uid].texts("tunnels"), tunnels)
	})
	if d, err = renameIDs(d, twins); err != nil {
		return nil, nil, err
	}
	maps.Copy(moves, twins)
	return d, moves, nil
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
