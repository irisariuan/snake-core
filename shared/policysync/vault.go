package policysync

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
)

// vault has the tunnels that the person saves for all devices, with their keys
// and sign-ins, for the devices on which that is switched on. It lies in the
// document sealed (Safe), also in what a device keeps on disk; a device without
// the switch hands it on as it is.
type vault struct {
	// ID is made with it. In another vault nothing that a device remembers
	// holds: it may have been filled by one that knew less.
	ID string `json:"id"`
	// Tunnels are by the document's id of the tunnel.
	Tunnels map[string]Fields `json:"tunnels"`
	// Gone are tunnels deleted on a device, or taken out: the others keep
	// theirs, each for itself.
	Gone []string `json:"gone"`
	// Renewed: made after the person took all tunnels out. A device that slept
	// through that puts none of them back.
	Renewed bool `json:"renewed,omitempty"`
}

func readVault(data []byte) (*vault, error) {
	var parts map[string]json.RawMessage
	var v vault
	if json.Unmarshal(data, &parts) != nil || json.Unmarshal(data, &v) != nil || parts["id"] == nil || v.Tunnels == nil || v.Gone == nil {
		return nil, ErrUnreadable
	}
	return &v, nil
}

func (v *vault) data() []byte {
	c := *v
	if c.Gone == nil {
		c.Gone = []string{}
	}
	data, _ := json.Marshal(c)
	return data
}

func (v *vault) same(o *vault) bool {
	return v != nil && o != nil && v.ID == o.ID && v.Renewed == o.Renewed && maps.Equal(setOf(v.Gone), setOf(o.Gone)) && maps.EqualFunc(v.Tunnels, o.Tunnels, Fields.same)
}

// Safe seals the tunnels in the document and opens them.
type Safe interface {
	Open(Sealed) ([]byte, error)
	// Seal takes the key with this id; "": one that is there. Where
	// there is none, it is up to the Safe to make one (Keys does not).
	Seal(data []byte, key string) (Sealed, error)
}

// removed is in the place of a vault that the person took out: that ends it on
// every device, while none at all is no word about it.
func removed() *Sealed { return &Sealed{Data: []byte{}} }

func (s *Sealed) isRemoved() bool { return s != nil && s.Key == "" && len(s.Data) == 0 }

// VaultState is what a device remembers of the vault.
type VaultState struct {
	// Vault is the id of the vault that the next two are about.
	Vault string `json:"vault,omitempty"`
	// Shared are the document's tunnels that are the same here, and which one
	// it is.
	Shared map[string]string `json:"shared,omitempty"`
	// Own are those that this device has its own for (its id), or deleted one:
	// it takes nothing for them and puts that one not there.
	Own map[string]string `json:"own,omitempty"`
	// Last is the vault after the last round that could open it.
	Last *Sealed `json:"last,omitempty"`
	// Gone are tunnels that were taken out, though the vault has them again: to
	// be said once more.
	Gone []string `json:"gone,omitempty"`
	// Seen: there was one, though it may not have been opened here.
	Seen bool `json:"seen,omitempty"`
	// Fresh: the person switched it on since the last round.
	Fresh bool `json:"fresh,omitempty"`
	// Sent is what holds if the last document arrived without an answer.
	Sent *VaultState `json:"sent,omitempty"`
}

// vaultRound makes this device's tunnels and those in the vault the same.
type vaultRound struct {
	tunnels []config.Tunnel
	links   map[string]string
	vault   vault
	// pulled is to be kept once the tunnels are saved, and done once the
	// vault is in the document.
	pulled, done VaultState
	notices      []Notice
	saved        set // this device's tunnels that are in the vault now
}

// vaultInput is what vaultRound starts from.
type vaultInput struct {
	tunnels       []config.Tunnel
	links, picked map[string]string
	// saved are this device's tunnels that belong in the vault, and wished
	// those of them that the person switched on since the last round.
	saved, wished set
	state         VaultState
	// last is the vault after the last round, theirs the one there is.
	last, theirs *vault
	// renewed: the tunnels were taken out before.
	renewed bool
	newID   func() string
}

func (in vaultInput) round() (*vaultRound, error) {
	r := &vaultRound{tunnels: slices.Clone(in.tunnels), links: map[string]string{}}
	maps.Copy(r.links, in.links)
	if in.theirs != nil {
		r.vault = *in.theirs
		r.vault.Tunnels = maps.Clone(in.theirs.Tunnels)
	} else {
		r.vault = vault{ID: in.newID(), Tunnels: map[string]Fields{}, Renewed: in.renewed}
	}
	v := &r.vault
	r.done = VaultState{Vault: v.ID, Shared: map[string]string{}, Own: map[string]string{}}
	isSame := in.theirs != nil && in.theirs.ID == in.state.Vault
	has := func(ref string) bool { return v.Tunnels[ref] != nil }
	// Taken out before, and back with an old copy or a device that did not hear
	// of it.
	out := setOf(in.state.Gone)
	if in.last != nil {
		out = setOf(in.state.Gone, in.last.Gone)
	}
	there := setOf(sorted(v.Tunnels))
	gone := setOf(v.Gone)
	for ref := range out {
		if !there[ref] {
			// Also in a new vault: saved again, such a tunnel is another one, as
			// the others would take this one out.
			gone[ref] = true
		} else if !v.Renewed || isSame {
			delete(v.Tunnels, ref)
			gone[ref] = true
		}
	}
	for ref, id := range in.state.Own {
		if isSame || !there[ref] {
			r.done.Own[ref] = id
		}
	}
	last, shared := in.last, in.state.Shared
	if !isSame {
		last, shared = nil, nil
	}
	r.saved = set{}
	for id := range in.saved {
		// Switched on again here, and the one there was removed since: what was
		// chosen for that one does not go back by itself.
		if !((in.state.Fresh || v.Renewed) && in.state.Vault != "" && !isSame) || in.wished[id] {
			r.saved[id] = true
		}
	}
	deleted, taken := set{}, set{}
	at := func(id string) int {
		return slices.IndexFunc(r.tunnels, func(t config.Tunnel) bool { return id != "" && t.ID == id })
	}

	// Deleted or taken out elsewhere.
	for ref, id := range in.state.Shared {
		if gone[ref] {
			r.done.Own[ref] = id
			if !in.wished[id] {
				delete(r.saved, id)
			}
		}
	}
	// One that stands for a tunnel there is not another one's too.
	for ref, id := range shared {
		if has(ref) && r.links[ref] == id && r.saved[id] {
			taken[id] = true
		}
	}
	// Those with a link first: the others may look the same.
	refs := sorted(v.Tunnels)
	unlinked := map[string]bool{}
	for _, ref := range refs {
		unlinked[ref] = at(r.links[ref]) < 0
	}
	slices.SortStableFunc(refs, func(a, b string) int {
		if unlinked[a] == unlinked[b] {
			return 0
		}
		if unlinked[a] {
			return 1
		}
		return -1
	})
	drop := func(ref string) {
		delete(v.Tunnels, ref)
		gone[ref], deleted[ref] = true, true
	}
	for _, ref := range refs {
		theirs, err := tunnelOf(v.Tunnels[ref])
		if err != nil {
			return nil, err
		}
		if id := shared[ref]; id != "" {
			i := at(id)
			// Another one may stand for it now: that is no edit of it.
			if i < 0 || r.links[ref] != id {
				drop(ref)
				continue
			}
			// Taken out here.
			if !r.saved[id] {
				drop(ref)
				r.done.Own[ref] = id
				continue
			}
			taken[id] = true
			var was *config.Tunnel
			if last != nil && last.Tunnels[ref] != nil {
				if t, err := tunnelOf(last.Tunnels[ref]); err == nil {
					was = &t
				}
			}
			r.merge(ref, i, was, theirs)
			r.done.Shared[ref] = id
			continue
		}
		if r.done.Own[ref] != "" {
			continue
		}
		free := func(alike func(config.Tunnel) bool) int {
			return slices.IndexFunc(r.tunnels, func(t config.Tunnel) bool { return !taken[t.ID] && alike(t) })
		}
		i := at(r.links[ref])
		if i < 0 {
			i = free(func(t config.Tunnel) bool { return opensTheSame(t, theirs) })
		}
		if i < 0 {
			i = free(func(t config.Tunnel) bool { return t.Type == theirs.Type && nameKey(t.Name) == nameKey(theirs.Name) })
		}
		if i < 0 {
			t := theirs
			t.ID = in.newID()
			t.Name = r.free(theirs.Name, theirs.Type, t.ID)
			r.tunnels = append(r.tunnels, t)
			r.links[ref] = t.ID
			taken[t.ID] = true
			if t.Name != theirs.Name {
				r.put(t, theirs, ref)
			}
			r.done.Shared[ref] = t.ID
			r.saved[t.ID] = true
			continue
		}
		id := r.tunnels[i].ID
		alike := opensTheSame(r.tunnels[i], theirs)
		// Only chosen in its place.
		if in.picked[ref] == id && !alike {
			continue
		}
		r.links[ref] = id
		if alike && !taken[id] {
			r.merge(ref, i, nil, theirs)
			r.done.Shared[ref] = id
			r.saved[id] = true
		} else {
			r.done.Own[ref] = id
			// Chosen just now, it goes there as one more.
			if !in.wished[id] && !taken[id] {
				delete(r.saved, id)
				r.notices = append(r.notices, Notice{Kind: TunnelApart, Name: r.tunnels[i].Name})
			}
		}
		taken[id] = true
	}
	ids := set{}
	for _, t := range r.tunnels {
		ids[t.ID] = true
	}
	for id := range r.saved {
		if !ids[id] {
			delete(r.saved, id)
		}
	}
	going := set{}
	for _, id := range r.done.Shared {
		going[id] = true
	}
	for _, t := range r.tunnels {
		if !r.saved[t.ID] || going[t.ID] {
			continue
		}
		known := filter(sorted(r.links), func(ref string) bool {
			return r.links[ref] == t.ID && !has(ref) && !gone[ref] && r.done.Own[ref] != t.ID && (in.picked[ref] != t.ID || shared[ref] == t.ID)
		})
		var ref string
		if len(known) > 0 {
			ref = known[0]
		} else {
			ref = in.newID()
		}
		r.links[ref] = t.ID
		v.Tunnels[ref] = tunnelFields(t)
		r.done.Shared[ref] = t.ID
	}
	v.Gone = sorted(gone)
	r.pulled = r.done
	// Not one that was saved again since.
	r.pulled.Gone = filter(sorted(out), func(ref string) bool {
		return (in.theirs == nil || !slices.Contains(in.theirs.Gone, ref)) && !(v.Renewed && !isSame && there[ref])
	})
	// An empty vault may not go to the document.
	if len(v.Tunnels) == 0 {
		r.done.Gone = v.Gone
	}
	r.pulled.Shared = map[string]string{}
	for ref, id := range r.done.Shared {
		if in.theirs != nil && in.theirs.Tunnels[ref] != nil {
			r.pulled.Shared[ref] = id
		}
	}
	for ref := range deleted {
		if in.theirs.Tunnels[ref] != nil && shared[ref] != "" {
			r.pulled.Shared[ref] = shared[ref]
		}
	}
	return r, nil
}

// merge joins one that this device and the document have. Whether it is
// switched on is up to each device.
func (r *vaultRound) merge(ref string, i int, was *config.Tunnel, there config.Tunnel) {
	t := &r.tunnels[i]
	mine := *t
	base := there
	if was != nil {
		base = *was
	}
	changed := func(a, b config.Tunnel) bool { return !opensTheSame(a, b) || a.FastHop != b.FastHop }
	// How it connects is one part: a key belongs to its address.
	if changed(there, mine) && (was == nil || changed(there, base)) {
		if changed(mine, base) {
			r.notices = append(r.notices, Notice{Kind: TunnelClash, Name: mine.Name})
		}
		t.Type, t.Conf, t.FastHop, t.Username, t.Password = there.Type, there.Conf, there.FastHop, there.Username, there.Password
	}
	if there.Name != mine.Name && (was == nil || there.Name != base.Name) {
		t.Name = r.free(there.Name, t.Type, mine.ID)
	}
	r.put(*t, there, ref)
}

// put writes down what t has other than there; the rest stays as it is, also
// what this version does not know.
func (r *vaultRound) put(t, there config.Tunnel, ref string) {
	now, old := tunnelFields(t), tunnelFields(there)
	out := maps.Clone(r.vault.Tunnels[ref])
	for _, k := range slices.Concat(sorted(now), sorted(old)) {
		if k != "enabled" && !same(now[k], old[k]) {
			out.put(k, now[k])
		}
	}
	r.vault.Tunnels[ref] = out
}

// free: two tunnels of a kind never have the same name.
func (r *vaultRound) free(name, kind, id string) string {
	out := name
	for n := 2; slices.ContainsFunc(r.tunnels, func(t config.Tunnel) bool {
		return t.ID != id && t.Type == kind && nameKey(t.Name) == nameKey(out)
	}); n++ {
		out = fmt.Sprintf("%s %d", name, n)
	}
	return out
}

func tunnelFields(t config.Tunnel) Fields { return fieldsFrom(t).without("id") }

func tunnelOf(f Fields) (config.Tunnel, error) {
	if !f.has("name") || !f.has("type") || !f.has("conf") {
		return config.Tunnel{}, ErrUnreadable
	}
	return into[config.Tunnel](f.without("id"))
}

func opensTheSame(a, b config.Tunnel) bool {
	return a.Type == b.Type && a.Conf == b.Conf && a.Username == b.Username && a.Password == b.Password
}
