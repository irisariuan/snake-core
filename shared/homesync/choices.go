package homesync

import (
	"context"
	"errors"
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/policysync"
)

// What is up to this device: which policies are on, and the encrypted DNS
// settings. To keep them to itself changes nothing, here or elsewhere. To share
// them again can change what runs here, so the person sees it first.

// KeepSwitches: from now on this device neither sends nor takes which policies
// are on.
func (s *Sync) KeepSwitches() error { return s.choose(func(k *kept) { k.OwnSwitches = true }) }

// KeepDNS is the same for the encrypted DNS settings.
func (s *Sync) KeepDNS() error { return s.choose(func(k *kept) { k.OwnDNS = true }) }

// ShareSwitches has this device sync again which policies are on, as the other
// devices have them. If that changes more here than what the person agreed to,
// it does nothing, and returns all that it would change.
func (s *Sync) ShareSwitches(ctx context.Context, agreed []policysync.SwitchChange) (left []policysync.SwitchChange, err error) {
	err = s.shareAgain(ctx, func(k kept) bool { return k.OwnSwitches }, func(c *config.Config, st policysync.State) (*config.Config, error) {
		var now *config.Config
		if now, left = policysync.SwitchesThere(c, st); slices.ContainsFunc(left, func(x policysync.SwitchChange) bool { return !slices.Contains(agreed, x) }) {
			return nil, nil
		}
		left = nil
		return now, nil
	}, func(k *kept) { k.OwnSwitches = false })
	if err != nil {
		left = nil
	}
	return left, err
}

// The encrypted DNS settings that all devices should have (ShareDNS).
const (
	DNSHere  = "here"  // this device's
	DNSThere = "there" // the others'
)

// ShareDNS has this device sync the encrypted DNS settings again. If they are
// not the same here and there and the person did not say which should count
// (which is ""), it does nothing and returns true.
func (s *Sync) ShareDNS(ctx context.Context, which string) (asks bool, err error) {
	if which != "" && which != DNSHere && which != DNSThere {
		return false, errors.New(`which settings should count is "here" or "there"`)
	}
	err = s.shareAgain(ctx, func(k kept) bool { return k.OwnDNS }, func(c *config.Config, st policysync.State) (*config.Config, error) {
		now, differs, err := policysync.DNSThere(c, st)
		if asks = err == nil && differs && which == ""; asks || err != nil {
			return nil, err
		}
		if which == DNSHere {
			return c, nil
		}
		return now, nil
	}, func(k *kept) { k.OwnDNS = false })
	return asks && err == nil, err
}

// shareAgain ends a choice of this device (isOwn), after a round, so that it
// knows what the others have now. with makes the settings that this device has
// from then on; nil: the person has to say something first. If only the last step
// fails (this device's file cannot be written), the settings are changed already
// and the choice stays: the same call again ends it.
func (s *Sync) shareAgain(ctx context.Context, isOwn func(kept) bool, with func(*config.Config, policysync.State) (*config.Config, error), end func(*kept)) error {
	s.mu.Lock()
	own := isOwn(s.kept)
	s.mu.Unlock()
	if s.o.Link {
		return ErrNoHome
	}
	if err := s.Now(ctx); err != nil || !own {
		return err
	}
	// No round comes between.
	select {
	case s.one <- struct{}{}:
		defer func() { <-s.one }()
	case <-ctx.Done():
		return ctx.Err()
	}
	for range tries {
		if s.ctx.Err() != nil {
			return errClosed
		}
		s.mu.Lock()
		k, gen := s.kept, s.gen
		s.mu.Unlock()
		if !isOwn(k) {
			return nil // said meanwhile
		}
		cfg, version, err := s.o.Read()
		if err != nil {
			return err
		}
		var now *config.Config
		if err := s.caught(func() (err error) { now, err = with(cfg, k.State); return err }); err != nil || now == nil {
			return err
		}
		s.mu.Lock()
		moved := s.gen != gen
		s.mu.Unlock()
		if moved {
			continue
		}
		if !same(cfg, now) {
			if _, err = s.o.Save(now, version); errors.Is(err, ErrMoved) {
				continue
			} else if err != nil {
				return refusal{err}
			}
		}
		return s.choose(end)
	}
	return errBusy
}
