package homesync

import (
	"cmp"
	"errors"
	"maps"
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/policysync"
)

// The devices can share tunnels, with their keys and sign-ins: those that the
// person saves for all devices, one by one. It is off until the person switches it
// on for this device, and then no tunnel of its own goes to the others before the
// person says so. The home device cannot open them.

// tunnelChoices is what the person chose about tunnels and no round has taken in
// yet. It is not in kept.State, which a round replaces: with puts the two
// together.
type tunnelChoices struct {
	// Off and Fresh: they were switched off, or on, since. Removing: they are to
	// be taken from the home device, which ends it on the other devices as well.
	Off      bool `json:"off,omitempty"`
	Fresh    bool `json:"fresh,omitempty"`
	Removing bool `json:"removing,omitempty"`
	// Anew: what was known of them does not count.
	Anew bool `json:"anew,omitempty"`
	// Wishes are tunnels to save for all devices (true) or to take out.
	Wishes map[string]bool `json:"wishes,omitempty"`
	// Shares are for exits (uids).
	Shares map[string]policysync.Share `json:"shares,omitempty"`
	// Picks are tunnels of this device in the place of the document's.
	Picks map[string]string `json:"picks,omitempty"`
}

// with is the State for a round.
func (c tunnelChoices) with(st policysync.State, paused *policysync.VaultState) policysync.State {
	if c.Anew {
		st.Vault, st.Saved = nil, nil
	}
	switch {
	case c.Off:
		st.Vault = nil
	case c.Fresh:
		v := policysync.VaultState{}
		if was := cmp.Or(st.Vault, paused); was != nil && !c.Anew {
			v = *was
		}
		v.Fresh = true
		st.Vault = &v
	}
	if len(c.Wishes) > 0 {
		saved := slices.DeleteFunc(slices.Clone(st.Saved), func(id string) bool { _, ok := c.Wishes[id]; return ok })
		st.Saved = append(saved, c.wished()...)
	}
	if len(c.Picks) > 0 {
		merged := func(m map[string]string) map[string]string {
			out := map[string]string{}
			maps.Copy(out, m)
			maps.Copy(out, c.Picks)
			return out
		}
		st.Links, st.Picked = merged(st.Links), merged(st.Picked)
	}
	return st
}

func (c tunnelChoices) wished() []string {
	var out []string
	for _, id := range slices.Sorted(maps.Keys(c.Wishes)) {
		if c.Wishes[id] {
			out = append(out, id)
		}
	}
	return out
}

// pulled is what is left once a round's Pulled is kept, and done once its Done
// is.
func (c tunnelChoices) pulled(r *policysync.Result) tunnelChoices {
	c.Off, c.Fresh, c.Anew, c.Picks, c.Shares = false, false, false, nil, r.Shares
	return c
}

func (c tunnelChoices) done(r *policysync.Result) (left tunnelChoices) {
	if r.VaultProblem != nil {
		left.Wishes = c.Wishes
	}
	return left
}

// sharesTunnels: this device shares tunnels as of now.
func (k kept) sharesTunnels() bool { return k.Tunnel.with(k.State, k.Paused).Vault != nil }

// Tunnels is how it goes with them (View).
type Tunnels struct {
	// On: this device has what the person saves for all devices.
	On bool `json:"on"`
	// Saved are this device's tunnels that are saved for all devices, also while
	// it is off here.
	Saved []string `json:"saved"`
	// Shares are the exits (uids) that share something else than their saved
	// tunnels.
	Shares map[string]policysync.Share `json:"shares,omitempty"`
	// Problem is why the tunnels are not the same everywhere, though the
	// policies are.
	Problem string `json:"problem,omitempty"`
}

func (k kept) tunnels() Tunnels {
	st := k.Tunnel.with(k.State, k.Paused)
	t := Tunnels{On: st.Vault != nil, Saved: append([]string{}, st.Saved...), Shares: st.Base.Shares()}
	maps.Copy(t.Shares, k.Tunnel.Shares)
	maps.DeleteFunc(t.Shares, func(_ string, s policysync.Share) bool { return s == policysync.ShareSaved })
	return t
}

// ShareTunnels switches it on or off for this device. Every device keeps the
// tunnels that it has. remove, with off: nobody shares them any more.
func (s *Sync) ShareTunnels(on, remove bool) error {
	return s.chooseTunnels(func(k *kept) { k.shareTunnels(on, remove) })
}

func (k *kept) shareTunnels(on, remove bool) {
	c := &k.Tunnel
	if k.sharesTunnels() == on && !remove || on && k.sharesTunnels() {
		return
	}
	if on {
		c.Off, c.Fresh = false, true
		return // Removing stays: what was to go does so first
	}
	if was := c.with(k.State, k.Paused).Vault; !remove {
		k.Paused = was
	} else {
		k.Paused, c.Removing, c.Anew = nil, true, true
		if k.Sent != nil {
			// What was sent before is from another choice.
			sent := *k.Sent
			sent.Removed, k.Sent = "", &sent
		}
	}
	c.Off, c.Fresh, c.Wishes = true, false, nil
}

// SaveTunnels saves these tunnels of this device for all devices, with their keys,
// or takes them out: then every device keeps the ones that it has.
func (s *Sync) SaveTunnels(tunnels []string, on bool) error {
	return s.chooseTunnels(func(k *kept) { k.saveTunnels(tunnels, on) })
}

func (k *kept) saveTunnels(tunnels []string, on bool) {
	if len(tunnels) == 0 || !on && !k.sharesTunnels() {
		return
	}
	k.shareTunnels(true, false)
	wishes := map[string]bool{}
	maps.Copy(wishes, k.Tunnel.Wishes)
	for _, id := range tunnels {
		wishes[id] = on
	}
	k.Tunnel.Wishes = wishes
}

// SetShare says which tunnels of an exit (its uid) the devices share. When it is
// less, every device keeps the ones that it has there; when it is more, the others
// take over the list of this device. saving are tunnels that the person also wants
// to save for all devices: by the choice alone no key goes there.
func (s *Sync) SetShare(exit string, share policysync.Share, saving []string) error {
	switch share {
	case policysync.ShareSaved, policysync.ShareNone, policysync.ShareAll:
	default:
		return errors.New(`what an exit shares is "saved", "own" or "all"`)
	}
	if exit == "" {
		return errors.New("this exit has not been synced yet")
	}
	return s.chooseTunnels(func(k *kept) {
		k.saveTunnels(saving, true)
		shares := map[string]policysync.Share{}
		maps.Copy(shares, k.Tunnel.Shares)
		shares[exit] = share
		k.Tunnel.Shares = shares
	})
}

func (s *Sync) chooseTunnels(do func(*kept)) error {
	if s.o.Link {
		return ErrNoHome
	}
	return s.choose(do)
}

// UseFor has a tunnel of this device be in the place of one that the exits here
// lack (config.Missing.ID), on this device, and from now on.
func (s *Sync) UseFor(tunnel, missing string) error {
	for range tries {
		k, gen, err := s.chosen()
		if err != nil {
			return err
		}
		cfg, version, err := s.o.Read()
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(cfg.Tunnels, func(t config.Tunnel) bool { return t.ID == tunnel }) {
			return errors.New("this device has no such tunnel")
		}
		if !slices.ContainsFunc(cfg.Exits, func(e config.Exit) bool {
			return slices.ContainsFunc(e.Missing, func(m config.Missing) bool { return m.Kind == config.MissingTunnel && m.ID == missing })
		}) {
			if k.Tunnel.with(k.State, k.Paused).Picked[missing] == tunnel {
				return nil // a round was faster
			}
			return errors.New("no exit lacks this tunnel any more")
		}
		var now *config.Config
		if err := s.caught(func() error {
			now = policysync.UseFor(cfg, k.Tunnel.with(k.State, k.Paused), tunnel, missing)
			return nil
		}); err != nil {
			return err
		}
		s.mu.Lock()
		moved := s.gen != gen
		s.mu.Unlock()
		if moved {
			continue
		}
		// First: with the settings alone, the round would take it for one more
		// tunnel.
		if err := s.choose(func(k *kept) {
			picks := map[string]string{}
			maps.Copy(picks, k.Tunnel.Picks)
			picks[missing] = tunnel
			k.Tunnel.Picks = picks
		}); err != nil {
			return err
		}
		if _, err = s.o.Save(now, version); errors.Is(err, ErrMoved) {
			continue
		} else if err != nil {
			_ = s.choose(func(k *kept) {
				picks := maps.Clone(k.Tunnel.Picks)
				delete(picks, missing)
				k.Tunnel.Picks = picks
			})
			return err
		}
		return nil
	}
	return errBusy
}
