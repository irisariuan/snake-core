package policysync

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
)

// Round makes the settings of a device and what the devices share the same.
//
// The caller saves Result.Config and keeps Pulled, then puts Result.Doc in its
// place, if Uploads, and keeps Done. Both only on top of what the round began
// with: where the settings or the document changed meanwhile, it does another
// round, with the State that it kept. It also changes the State when the person
// decides something between two rounds:
//   - A tunnel to save for all devices goes in Saved and Wished, and leaves
//     both when the person takes that back.
//   - What stays on this device while the others keep it goes in Here.
//   - Wished, Shares, Removing and Taking are given again until a round with
//     them is Done: Pulled says nothing of them (what is left of Shares is in
//     the result). Wished also while there is a VaultProblem.
//   - Sharing tunnels begins with a new Vault, with Fresh, and ends with none
//     and nothing in Saved. It ends too when another device took them all out
//     (Vault.Seen, not Fresh, and the document's vault is removed).
type Round struct {
	// Config are this device's settings, as Validate leaves them.
	Config *config.Config
	// State is what the last round kept.
	State State
	// Cloud is what the devices share now; nil: nothing is there.
	Cloud *Doc
	// Wished are the tunnels that the person chose to save for all devices
	// since the last round.
	Wished []string
	// Shares are the exits (uids) for which the person chose since then which
	// tunnels are shared.
	Shares map[string]Share
	// OwnSwitches: which policies are on is up to this device, and OwnDNS: so
	// are the encrypted DNS settings.
	OwnSwitches, OwnDNS bool
	// Removing is what is kept on this device from now on and is to go from the
	// others, and Taking what is on all devices again, as the others have it.
	Removing, Taking []Item
	// Key is the id of the key that Cloud was sealed with, for its tunnels
	// too: the other devices have it.
	Key string
	// Safe opens the tunnels in Cloud; nil: this device does not share them (as
	// without State.Vault), and leaves what is there.
	Safe Safe
	// NewID makes ids that nothing else has.
	NewID func() string
	// History: the document says of each part which change it comes from. Line is
	// that of the home device now (synchome.Info); "": it lies elsewhere.
	History bool
	Line    string
}

// Result is what comes of a round.
type Result struct {
	// Config are the settings that this device should have now.
	Config *config.Config
	// Doc is what the devices should share now.
	Doc *Doc
	// Uploads: Cloud lacks something of Doc.
	Uploads bool
	Notices []Notice
	// Pulled is what to keep once Config is saved, and Done once Doc is there
	// too.
	Pulled, Done State
	// Shares are the choices that are still to be said while only Pulled holds.
	Shares map[string]Share
	// VaultProblem is why the tunnels were left out.
	VaultProblem error
}

type round struct {
	Round
	state  State
	config *config.Config // with the document's switches, unless this device syncs its own
	theirs *Doc
	links  map[string]string
	own    *own
	taken  takenIDs
	shares map[string]Share
	// open are the document's tunnels in the vault and Elsewhere; nil: they are
	// closed here.
	open  set
	vault *vaultRound
}

// Do changes nothing that it is given.
func (in Round) Do() (*Result, error) {
	if err := in.move(); err != nil {
		return nil, err
	}
	r := &round{Round: in, state: in.State}
	settings := clone(in.Config)
	if !hasExits(settings) {
		return nil, ErrNoExits
	}
	fillUIDs(settings, in.NewID)
	h, err := hereInput{
		config: settings, state: &r.state, removing: itemsOf(in.Removing), taking: itemsOf(in.Taking), ownSwitches: in.OwnSwitches, ownDNS: in.OwnDNS, cloud: in.Cloud,
	}.split()
	if err != nil {
		return nil, err
	}
	if !hasExits(h.shared) {
		// The others' version of a policy goes by an exit that is taken from
		// them. The apps do not offer that.
		return nil, ErrNoExits
	}
	r.taken = h.takenIDs()
	held := r.state.holding(h.held)
	if in.Cloud != nil {
		r.state.release(h.held, h.shared, h.items)
	}
	c := h.shared
	out := &Result{}
	cloud, sealed := r.openVault(c, out)
	before := r.state

	fillUIDs(c, in.NewID)
	if base := r.state.Base; cloud != nil && base != nil && (cloud.ID != base.ID || cloud.Count < base.Count) {
		// Emptied and filled again, begun anew by a device that could not open
		// it, or an old copy put back: they never met.
		r.state.Base, r.state.Local = nil, nil
	}
	// Nothing there though something was: it was emptied, which is no word
	// about the policies. This device's go there again.
	r.theirs = cloud
	if cloud == nil {
		r.theirs = r.state.Base
	}
	if r.vault != nil {
		r.open = setOf(sorted(r.vault.vault.Tunnels))
	} else if r.theirs == nil || r.theirs.Vault == nil || r.theirs.Vault.isRemoved() {
		r.open = set{}
	}
	if r.theirs != nil && r.open != nil {
		for _, ref := range r.theirs.Elsewhere {
			r.open[ref] = true
		}
	}
	kept := c
	mask := func() {
		if r.config = kept; in.OwnSwitches {
			r.config = withSwitches(kept, r.theirs, r.state.Base, r.state.Local, false)
		}
	}
	mask()
	if r.state.Device == "" {
		r.state.Device = in.NewID()
	}
	r.shares = maps.Clone(in.Shares)
	r.settle()

	mine, links, err := r.export(in.Cloud)
	if err != nil {
		return nil, err
	}
	if r.theirs != nil {
		used := map[string][]string{}
		for _, e := range c.Exits {
			used[e.UID] = e.Tunnels
		}
		twins := Twins(r.state.Base, mine, r.theirs, !in.OwnSwitches, func(uid string, refs []string) bool {
			return slices.EqualFunc(refs, used[uid], func(ref, id string) bool { return r.links[ref] == id })
		})
		if len(twins) > 0 {
			kept = clone(kept)
			for i := range kept.Policies {
				twin(&kept.Policies[i].UID, twins)
			}
			for i := range kept.Profiles {
				twin(&kept.Profiles[i].UID, twins)
			}
			for i := range kept.Exits {
				twin(&kept.Exits[i].UID, twins)
			}
			mask()
			for old, uid := range twins {
				if s, ok := r.shares[old]; ok {
					delete(r.shares, old)
					r.shares[uid] = s
				}
			}
			r.settle()
			if mine, links, err = r.export(in.Cloud); err != nil {
				return nil, err
			}
		}
	}

	doc, copies := mine, map[string]string{}
	if r.theirs != nil {
		m := Merge{Base: r.state.Base, Mine: mine, Theirs: r.theirs, On: sorted(uidsOn(kept)), NewID: in.NewID}
		if in.OwnSwitches {
			m.Runs = runsIn(kept)
		}
		if p, ok := kept.Profile(kept.DefaultProfile); ok {
			m.Home = p.UID
		}
		merged := m.Do()
		doc, copies, out.Notices = merged.Doc, merged.Copies, merged.Notices
	}
	if r.vault != nil {
		out.Notices = append(out.Notices, r.vault.notices...)
	}
	doc.Vault, doc.Format = sealed, Format
	if r.theirs != nil {
		doc.Elsewhere = r.theirs.Elsewhere
	}
	// A new one where nothing or an old copy is: the others may know of more
	// than this device, and what is not in it was not deleted.
	if replaced := cloud != nil && before.Base != nil && cloud.ID == before.Base.ID && r.state.Base == nil; cloud != nil && !replaced {
		doc.ID = cloud.ID
	} else {
		doc.ID = ""
	}
	if doc.ID == "" {
		doc.ID = in.NewID()
	}
	doc.Count, doc.Moved = 0, nil
	if cloud != nil {
		doc.Count, doc.Moved = cloud.Count, cloud.Moved
	}
	if out.Uploads = !doc.same(in.Cloud); out.Uploads {
		if before.Base != nil {
			doc.Count = max(doc.Count, before.Base.Count)
		}
		if doc.Count++; doc.Count > mostCounted {
			doc.ID, doc.Count = in.NewID(), 1
		}
	}
	if doc.History = nil; cloud != nil {
		doc.History = cloud.History
	}
	if out.Uploads {
		if doc.History = nil; in.History {
			doc.History = in.history(doc, before.Base, r.state.Device)
		}
	}
	out.Doc = doc

	called := names{folders: doc.renamedFrom(folders, mine), policies: copies}
	result, err := r.applied(doc, links, called, in.Config.MITM.AcceptIncoming)
	if err != nil {
		return nil, err
	}
	final := result
	if in.OwnSwitches {
		final = keepingSwitches(result, kept, called.folders)
		r.sayArrived(out, kept, result, copies)
	}
	if kept.DefaultProfile != 0 && final.DefaultProfile == 0 {
		if p, ok := kept.Profile(kept.DefaultProfile); ok {
			out.Notices = append(out.Notices, Notice{Kind: DefaultProfileDeleted, Name: p.Name})
		}
	}

	s := State{Links: links, Picked: map[string]string{}, Vault: r.state.Vault, Saved: r.state.Saved, Device: r.state.Device, Own: r.own.all(final)}
	for ref, id := range r.state.Picked {
		if links[ref] == id {
			s.Picked[ref] = id
		}
	}
	out.Pulled, out.Done = s, s
	out.Done.Base, out.Done.Local = doc, localOf(result, routersOf(result))
	if r.vault != nil {
		out.Pulled.Vault, out.Done.Vault = &r.vault.pulled, &r.vault.done
	}
	out.Pulled.Base = r.theirs
	if out.Pulled.Local, err = r.pulledLocal(doc, links, final); err != nil {
		return nil, err
	}

	// Only now what is kept here: the state is about the rest.
	moved := map[kind]map[string]string{}
	if r.theirs != nil {
		for _, k := range []kind{folders, lists, mitmLists} {
			moved[k] = doc.renamed(k, mine)
		}
	}
	if out.Config, err = h.joined(final, moved, in.NewID); err != nil {
		return nil, err
	}
	out.Notices = append(out.Notices, h.notices...)
	if d := settings.DefaultProfile; d != 0 && out.Config.DefaultProfile == d {
		out.Notices = slices.DeleteFunc(out.Notices, func(n Notice) bool { return n.Kind == DefaultProfileDeleted })
	}
	for _, s := range []*State{&out.Pulled, &out.Done} {
		s.Here, s.Held, s.Lent = h.items.list(), held, h.lent
	}
	out.Shares = r.shares
	return out, nil
}

// move has this device go on with the ids that the document has now for what it
// knows by others (Doc.Moved).
func (in *Round) move() (err error) {
	if in.Cloud == nil || len(in.Cloud.Moved) == 0 {
		return nil
	}
	if in.Config, err = renameIDs(in.Config, in.Cloud.Moved); err != nil {
		return err
	}
	// Elsewhere can have the new ids already, though nothing uses them.
	var elsewhere []string
	if b := in.State.Base; b != nil {
		c := *b
		elsewhere, c.Elsewhere, in.State.Base = c.Elsewhere, nil, &c
	}
	if in.State, err = renameIDs(in.State, in.Cloud.Moved); err != nil {
		return err
	}
	if b := in.State.Base; b != nil {
		b.Elsewhere = elsewhere
	}
	type choices struct {
		Shares           map[string]Share
		Removing, Taking []Item
	}
	c, err := renameIDs(choices{in.Shares, in.Removing, in.Taking}, in.Cloud.Moved)
	in.Shares, in.Removing, in.Taking = c.Shares, c.Removing, c.Taking
	return err
}

// history is that of the document that goes in the place of Cloud.
func (in Round) history(doc, last *Doc, device string) *History {
	was, base := in.Cloud.clone(), last.clone()
	// The count of a device begins again in another document or line, so it is
	// another writer there.
	sum := sha256.Sum256([]byte(part(device, doc.ID, in.Line)))
	by := hex.EncodeToString(sum[:10])
	if in.Cloud == nil || doc.ID != in.Cloud.ID || was.History != nil && was.History.Line != "" && was.History.Line != in.Line {
		// Begun anew, or it goes on from an earlier copy.
		was = nil
	} else if was.History == nil {
		if base.ID != was.ID || base.Count > was.Count {
			base = nil
		}
		// It does not say how far this device had counted.
		by = in.NewID()
		was.adopt(base, change{by, 1}, in.NewID)
	}
	d := doc.clone()
	d.History = nil
	if was == nil {
		d.adopt(nil, change{}, in.NewID)
	} else {
		d.adopt(was, nextOf(by, was.History, base.clone().History), in.NewID)
	}
	d.History.Line = in.Line
	return d.History
}

func hasExits(c *config.Config) bool {
	return c.UseExits && !slices.ContainsFunc(c.Policies, func(p config.Policy) bool { return p.From == nil && p.Exit == "" })
}

func twin(uid *string, twins map[string]string) {
	if t := twins[*uid]; t != "" {
		*uid = t
	}
}

// openVault makes the tunnels of c and those in the document the same. It
// returns the document as it counts from here on, and its vault after the
// round.
func (r *round) openVault(c *config.Config, out *Result) (cloud *Doc, sealed *Sealed) {
	cloud = r.Cloud
	if cloud != nil {
		sealed = cloud.Vault
	}
	// Said again in a document that lacks it: tunnels saved from now on are new
	// ones.
	wasRemoved := r.state.Base != nil && r.state.Base.Vault.isRemoved() && sealed == nil
	if cloud == nil && wasRemoved {
		sealed = removed()
	}
	links := r.state.Links
	if r.Safe != nil && r.state.Vault != nil {
		if err := r.joinVault(c, &sealed, wasRemoved); err != nil {
			// The policies do not wait for it, and nothing is noted but that it
			// is there.
			if cloud != nil && cloud.Vault != nil && !cloud.Vault.isRemoved() {
				v := *r.state.Vault
				v.Seen, v.Fresh = true, false
				r.state.Vault = &v
			}
			out.VaultProblem = err
		}
	}
	// Taken out, and put back by a device that did not hear of it: it began the
	// document anew. Saved there again they are renewed, and another device's
	// own are not among those known here.
	again := false
	if r.state.Vault == nil && r.Safe != nil && r.state.Base != nil && r.state.Base.Vault.isRemoved() && cloud != nil && cloud.Vault != nil && !cloud.Vault.isRemoved() {
		if data, err := r.Safe.Open(*cloud.Vault); err == nil {
			if v, err := readVault(data); err == nil && !v.Renewed {
				for ref := range v.Tunnels {
					again = again || links[ref] != ""
				}
			}
		}
	}
	if again || wasRemoved {
		if cloud != nil {
			d := *cloud
			d.Vault = removed()
			cloud = &d
		}
		if again || sealed == nil {
			sealed = removed()
		}
	}
	return cloud, sealed
}

func (r *round) joinVault(c *config.Config, sealed **Sealed, wasRemoved bool) error {
	kept := *r.state.Vault
	var old *Sealed
	if r.Cloud != nil && !r.Cloud.Vault.isRemoved() {
		old = r.Cloud.Vault
	}
	if old != nil && kept.Sent != nil && old.same(kept.Sent.Last) {
		kept = *kept.Sent
	}
	in := vaultInput{
		tunnels: c.Tunnels, links: r.state.Links, picked: r.state.Picked, saved: setOf(r.state.Saved), wished: setOf(r.Wished), state: kept,
		renewed: r.Cloud != nil && r.Cloud.Vault.isRemoved() || wasRemoved, newID: r.NewID,
	}
	open := func(s *Sealed) (*vault, error) {
		data, err := r.Safe.Open(*s)
		if err != nil {
			return nil, err
		}
		return readVault(data)
	}
	var err error
	if old != nil {
		if in.theirs, err = open(old); err != nil {
			return err
		}
	}
	// One that cannot be opened any more says nothing.
	if kept.Last != nil {
		in.last, _ = open(kept.Last)
	}
	v, err := in.round()
	if err != nil {
		return err
	}
	if !v.vault.same(in.theirs) && (in.theirs != nil || len(v.vault.Tunnels) > 0) {
		key := r.Key
		if old != nil {
			key = old.Key
		}
		s, err := r.Safe.Seal(v.vault.data(), key)
		if err != nil {
			return err
		}
		*sealed = &s
	}
	if v.pulled.Last = old; !(*sealed).isRemoved() {
		v.done.Last = *sealed
	}
	// Removed before it was switched on here: not again.
	v.pulled.Seen = kept.Seen && !kept.Fresh || old != nil
	v.done.Seen = v.pulled.Seen || v.done.Last != nil
	v.pulled.Fresh = kept.Fresh && old == nil
	if !v.done.Last.same(old) {
		sent := v.done
		v.pulled.Sent = &sent
	}
	c.Tunnels, r.state.Links, r.state.Vault, r.state.Saved, r.vault = v.tunnels, v.links, &v.done, sorted(v.saved), v
	return nil
}

// settle says which tunnels each exit shares, here and there, and which ones
// are only this device's.
func (r *round) settle() {
	was, there, known := r.state.Base.shares(), r.theirs.shares(), byKey(r.theirs.clone().Exits, "uid")
	share := func(m map[string]Share, u string) Share {
		if s, ok := m[u]; ok {
			return s
		}
		return ShareSaved
	}
	changed := func(u string) bool { return known[u] != nil && share(there, u) != share(was, u) }
	now := maps.Clone(was)
	for u, s := range r.shares {
		// Chosen on another device too: that one was first.
		if changed(u) {
			delete(r.shares, u)
		} else {
			now[u] = s
		}
	}
	for u := range known {
		if changed(u) {
			now[u] = share(there, u)
		}
	}
	o := &own{device: r.state.Device, before: map[string]set{}, alone: set{}, whole: set{}, joined: set{}, saved: r.open, shared: set{}}
	for u, s := range now {
		switch s {
		case ShareNone:
			o.alone[u] = true
		case ShareAll:
			o.whole[u] = true
		}
	}
	for u, all := range r.state.Own {
		o.before[u] = setOf(all)
	}
	if r.vault != nil {
		for _, id := range r.vault.done.Shared {
			o.shared[id] = true
		}
	}
	named := func(exit string) (set, bool) {
		if o.alone[exit] {
			return nil, false
		}
		return r.open, r.open == nil || o.whole[exit]
	}
	for _, d := range []**Doc{&r.theirs, &r.state.Base} {
		if *d == nil {
			continue
		}
		*d = (*d).only(named)
		if r.open != nil {
			used := (*d).usedTunnels()
			maps.DeleteFunc((*d).Tunnels, func(ref string, _ Tunnel) bool { return !r.open[ref] && !used[ref] })
		}
	}
	// More is shared since, by its list, or by none on purpose.
	theirs := r.theirs.clone()
	for _, e := range theirs.Exits {
		u := e.text("uid")
		s := share(now, u)
		if changed(u) && (s == ShareAll || share(was, u) == ShareNone && s == ShareSaved) && (len(e.texts("tunnels")) > 0 || len(e.texts(ownTunnels)) == 0) {
			o.joined[u] = true
		}
	}
	r.links = linked(r.state.Links, theirs, r.config)
	o.links = r.links
	o.start(theirs, r.state.Base)
	r.own = o
}

// linked are this device's tunnels for those that the document names: linked
// before, or of the same kind and name.
func linked(links map[string]string, d *Doc, c *config.Config) map[string]string {
	mine, out := tunnelIDs(c), map[string]string{}
	maps.Copy(out, links)
	for ref, t := range d.Tunnels {
		if mine[out[ref]] {
			continue
		}
		if i := slices.IndexFunc(c.Tunnels, func(m config.Tunnel) bool { return m.Type == t.Type && nameKey(m.Name) == nameKey(t.Name) }); i >= 0 {
			out[ref] = c.Tunnels[i].ID
		}
	}
	return out
}

func (r *round) export(cloud *Doc) (*Doc, map[string]string, error) {
	brought := routersOf(r.config)
	e := &export{
		config: r.config, state: &r.state, theirs: r.theirs.clone(), there: &Doc{}, now: localOf(r.config, brought), brought: brought,
		links: maps.Clone(r.links), tunnels: map[string]Tunnel{}, mine: tunnelIDs(r.config), own: r.own, shares: r.shares, newID: r.NewID,
	}
	for _, d := range []*Doc{r.state.Base, r.theirs} {
		if d != nil {
			maps.Copy(e.tunnels, d.Tunnels)
		}
	}
	for _, d := range []*Doc{r.State.Base, cloud} {
		if d != nil {
			for _, t := range d.Tunnels {
				e.wereNamed = append(e.wereNamed, t.Name)
			}
		}
	}
	if r.theirs != nil {
		c, err := r.applied(r.theirs, r.links, r.since(r.theirs), false)
		if err != nil {
			return nil, nil, err
		}
		e.there = localOf(c, routersOf(c))
	}
	return e.doc(), e.links, nil
}

// since are the folders that got another name in the document since the last
// round.
func (r *round) since(d *Doc) names {
	if r.state.Base == nil {
		return names{}
	}
	return names{folders: d.renamedFrom(folders, r.state.Base)}
}

// renamedFrom are the old names by the new ones.
func (d *Doc) renamedFrom(k kind, base *Doc) map[string]string {
	out := map[string]string{}
	for old, n := range d.renamed(k, base) {
		out[n] = old
	}
	return out
}

func (r *round) applied(d *Doc, links map[string]string, called names, accepts bool) (*config.Config, error) {
	return apply{doc: d, config: r.config, links: links, own: r.own, taken: r.taken, names: called, accepts: accepts}.do()
}

// sayArrived: policies are new here and on elsewhere, but this device does not
// sync that.
func (r *round) sayArrived(out *Result, kept, result *config.Config, copies map[string]string) {
	had, on := map[int]bool{}, uidsOn(result)
	for _, p := range kept.Policies {
		had[p.ID] = true
	}
	var fresh []string
	for _, p := range result.Policies {
		if _, isCopy := copies[p.UID]; !had[p.ID] && on[p.UID] && !isCopy {
			fresh = append(fresh, p.Name)
		}
	}
	if len(fresh) > 0 {
		out.Notices = append(out.Notices, Notice{Kind: ArrivedOff, Names: fresh})
	}
}

// pulledLocal is how theirs looks here, for a round after one whose document
// did not get there.
func (r *round) pulledLocal(doc *Doc, links map[string]string, final *config.Config) (*Doc, error) {
	if r.theirs == nil {
		return nil, nil
	}
	c, err := r.applied(r.theirs, links, r.since(r.theirs), false)
	if err != nil {
		return nil, err
	}
	out := localOf(c, routersOf(c))
	// A name given here to an exit that has none there is still to be said.
	there, now := byKey(r.theirs.Exits, "uid"), map[string]string{}
	var was map[string]Fields
	wasDefault := ""
	if r.state.Local != nil {
		was, wasDefault = byKey(r.state.Local.Exits, "uid"), r.state.Local.DefaultProfile
	}
	for _, e := range final.Exits {
		if _, ok := now[e.UID]; !ok {
			now[e.UID] = e.Name
		}
	}
	for _, f := range out.Exits {
		u := f.text("uid")
		if t := there[u]; t == nil || t["name"] != nil {
			continue
		}
		if n, ok := was[u]["name"]; ok {
			f["name"] = n
		} else if n, ok := now[u]; ok {
			f["name"] = n
		}
	}
	// The default profile chosen here is still to be said, too.
	if doc.DefaultProfile != r.theirs.DefaultProfile {
		out.DefaultProfile = wasDefault
	}
	return out, nil
}
