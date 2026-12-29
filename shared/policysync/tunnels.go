package policysync

import (
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
)

// What a caller of Round needs for the tunnels that the devices share.

// TunnelsRemoved: another device took the tunnels out while this one, with state,
// shared them. That ends it here: the caller does the round without a Vault.
func (d *Doc) TunnelsRemoved(state State) bool {
	return d != nil && d.Vault.isRemoved() && state.Vault != nil && state.Vault.Seen && !state.Vault.Fresh
}

// HasTunnels: there are tunnels in it, for the devices that share them.
func (d *Doc) HasTunnels() bool { return d != nil && d.Vault != nil && !d.Vault.isRemoved() }

// VaultID tells the vault from one that a device begins later; "": there is none.
func (d *Doc) VaultID(safe Safe) string {
	if !d.HasTunnels() {
		return ""
	}
	if data, err := safe.Open(*d.Vault); err == nil {
		if v, err := readVault(data); err == nil && v.ID != "" {
			return v.ID
		}
	}
	return "?" // one that cannot be opened
}

// RemoveTunnels is the document without them, and with a word to the other
// devices that this ends it. They keep the tunnels that they have.
func (d *Doc) RemoveTunnels() *Doc {
	out := *d
	out.Vault = removed()
	return &out
}

// Shares are the exits (uids) that share something else than their saved tunnels.
func (d *Doc) Shares() map[string]Share { return d.shares() }

// UseFor is c with a tunnel of this device in the place of one of the document
// (ref) that it lacks. The caller also puts the two in State.Links and
// State.Picked.
func UseFor(c *config.Config, state State, tunnel, ref string) *config.Config {
	out, there := clone(c), byKey(state.Base.clone().Exits, "uid")
	for i := range out.Exits {
		e := &out.Exits[i]
		n := len(e.Missing)
		if e.Missing = slices.DeleteFunc(e.Missing, func(m config.Missing) bool { return m.Kind == config.MissingTunnel && m.ID == ref }); len(e.Missing) == n {
			continue
		}
		// In the document's order, or it would change on the other devices.
		behind := set{}
		if order := there[e.UID].texts("tunnels"); slices.Contains(order, ref) {
			for _, r := range order[slices.Index(order, ref)+1:] {
				if id := state.Links[r]; id != "" && id != tunnel {
					behind[id] = true
				}
			}
		}
		at := slices.IndexFunc(e.Tunnels, func(id string) bool { return behind[id] })
		if at < 0 {
			at = len(e.Tunnels)
		}
		if k := slices.Index(e.Tunnels, tunnel); k >= 0 {
			if k < at {
				continue
			}
			e.Tunnels = slices.Delete(e.Tunnels, k, k+1)
		}
		e.Tunnels = slices.Insert(e.Tunnels, at, tunnel)
	}
	return out
}
