package policysync

import (
	"maps"
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
)

// An exit can use tunnels that are not saved for all devices. Those stay on
// their device: the document says only which devices have such a tunnel
// there, so that a device without one blocks the traffic and does not send
// it another way.
const (
	ownTunnels = "own_tunnels"
	// apart says of an exit which tunnels it shares (Share): true: none, so
	// the document names none; false: all; not there: the saved ones.
	apart = "tunnels_apart"
	// someone stands for a device that is not known.
	someone = "?"
)

// Share says which tunnels of an exit the person's devices share.
type Share string

const (
	// ShareSaved: those that are saved for all devices. A device's others stay
	// unnamed.
	ShareSaved Share = "saved"
	// ShareNone: each device chooses for itself.
	ShareNone Share = "own"
	// ShareAll: the whole list, by name also what is not saved for all.
	ShareAll Share = "all"
)

func (f Fields) share() Share {
	switch f[apart] {
	case true:
		return ShareNone
	case false:
		return ShareAll
	}
	return ShareSaved
}

// sharesMore: the choice went to this from old, and the list of the device
// where that was made became everyone's.
func (f Fields) sharesMore(old Fields) bool {
	return f.share() != old.share() && (f.share() == ShareAll || old.share() == ShareNone)
}

// own tells this device's own tunnels in the exits from those that the devices
// share.
type own struct {
	// device is this one, as the document names it.
	device string
	// fresh: it has got no policies and no profiles from others so far.
	fresh  bool
	shared set // this device's tunnels that are in the vault
	links  map[string]string
	refs   map[string]set // the document's tunnels of each exit
	before map[string]set // what each exit used for itself after the last round
	// alone are the exits where each device has its own choice (ShareNone),
	// whole those with the whole list (ShareAll), and joined those where another
	// device began to share more: its list is everyone's now.
	alone, whole, joined set
	saved                set // the document's tunnels in the vault; nil: nobody could look
}

func (o *own) start(theirs, base *Doc) {
	o.fresh = base == nil || len(base.Policies)+len(base.Profiles) == 0
	o.refs = map[string]set{}
	there := byKey(theirs.Exits, "uid")
	for u, f := range there {
		o.refs[u] = setOf(f.texts("tunnels"))
	}
	if base == nil {
		return
	}
	// One that is no longer named there was taken out of the exit, or out of
	// the vault: then its device says so.
	for u, f := range byKey(base.Exits, "uid") {
		if o.saved == nil {
			// Of a list that had them all, no word about the vault.
			if len(there[u].texts(ownTunnels)) > 0 || f.share() == ShareAll && !o.whole[u] {
				continue
			}
		}
		if o.refs[u] == nil {
			o.refs[u] = set{}
		}
		for _, ref := range f.texts("tunnels") {
			o.refs[u][ref] = true
		}
	}
}

// has says whether the exit uses the tunnel for this device, and not as one
// that is shared.
func (o *own) has(tunnel, exit string) bool {
	if o.whole[exit] {
		return false
	}
	if o.alone[exit] {
		return true
	}
	if o.shared[tunnel] {
		return false
	}
	// Shared again: what stands for one in the vault is no own one there, also
	// while this device cannot look into it.
	if o.saved == nil && o.joined[exit] {
		for _, id := range o.links {
			if id == tunnel {
				return false
			}
		}
	}
	// Another device that adds one it can stand for does not change that.
	if o.before[exit][tunnel] {
		return true
	}
	for ref := range o.refs[exit] {
		if o.links[ref] == tunnel {
			return false
		}
	}
	return true
}

// names says whether the document may name this tunnel (its id there) in the
// exit.
func (o *own) names(ref, exit string) bool { return o.whole[exit] || o.saved == nil || o.saved[ref] }

// all is what each exit uses for this device alone.
func (o *own) all(c *config.Config) map[string][]string {
	mine := tunnelIDs(c)
	out := map[string][]string{}
	for _, e := range c.Exits {
		if e.UID == "" {
			continue
		}
		if own := filter(e.Tunnels, func(t string) bool { return mine[t] && o.has(t, e.UID) }); len(own) > 0 {
			out[e.UID] = sorted(setOf(own))
		}
	}
	return out
}

func tunnelIDs(c *config.Config) set {
	s := set{}
	for _, t := range c.Tunnels {
		s[t.ID] = true
	}
	return s
}

// joinedTunnels is the list from the document with this device's own ones of
// now in it, each behind what it follows.
func joinedTunnels(all, now []string, own func(string) bool) []string {
	out := slices.Clone(all)
	for i, t := range now {
		if !own(t) || slices.Contains(out, t) {
			continue
		}
		at := 0
		for j := i - 1; j >= 0; j-- {
			if k := slices.Index(out, now[j]); k >= 0 {
				at = k + 1
				break
			}
		}
		out = slices.Insert(out, at, t)
	}
	return out
}

// marked says in the document whether this device has its own tunnel there.
func (o *own) marked(f Fields, exit string, has, waits bool) Fields {
	f = maps.Clone(f)
	devices := setOf(f.texts(ownTunnels))
	if o.whole[exit] {
		// Nobody has one besides the list.
		if len(f.texts("tunnels")) == 0 && (waits || devices[someone]) {
			f[ownTunnels] = list([]string{someone})
		} else {
			delete(f, ownTunnels)
		}
		return f
	}
	if has {
		delete(devices, someone)
		devices[o.device] = true
	} else {
		delete(devices, o.device)
		// Blocked here until the person says otherwise, also when the tunnel
		// deleted here was the only one.
		if waits && len(devices) == 0 {
			devices[someone] = true
		}
	}
	f.put(ownTunnels, list(sorted(devices)))
	return f
}

func (f Fields) setShare(s Share) {
	if s == ShareSaved {
		delete(f, apart)
	} else {
		f[apart] = s == ShareNone
	}
}

// shares are those of the exits, where it is not the usual.
func (d *Doc) shares() map[string]Share {
	out := map[string]Share{}
	if d != nil {
		for _, e := range d.Exits {
			if s := e.share(); s != ShareSaved {
				out[e.text("uid")] = s
			}
		}
	}
	return out
}

// only is the document with tunnels taken out of the exits that keep says; a
// device used them. all: the names of unused ones too.
func (d *Doc) only(keep func(exit string) (tunnels set, all bool)) *Doc {
	if d == nil {
		return nil
	}
	out := d.clone()
	for i, e := range out.Exits {
		tunnels, all := keep(e.text("uid"))
		if all {
			continue
		}
		had := e.texts("tunnels")
		left := filter(had, func(t string) bool { return tunnels[t] })
		if len(left) == len(had) {
			continue
		}
		e.put("tunnels", list(left))
		if len(e.texts(ownTunnels)) == 0 {
			e[ownTunnels] = list([]string{someone})
		}
		out.Exits[i] = e
	}
	return out
}
