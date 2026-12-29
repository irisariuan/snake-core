package homesync

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/irisariuan/snake-core/shared/policysync"
	"github.com/irisariuan/snake-core/shared/synchome"
)

// A device with Options.Link is a link between iCloud and the home device: it
// joins what the two have (policysync.Link) and leaves its own settings to
// iCloud. There can be several, as the history in both documents says what each
// of them has to know. While iCloud's has none, because an older app wrote it,
// only what a link remembers tells a removal from something new. The one that
// joined last remembers enough: the home device names it, and just that one goes
// on and gives iCloud's document a history again (TakeLink: another one instead).
// Only the app reaches iCloud, so the app begins each round (Join) with what is
// there: after a change in iCloud, and while View.Waiting. In between this only
// hears whether the home device has something new.

// errNoLink: the person has not made this device the link, or the home device
// forgot who it is.
var errNoLink = errors.New("no device is the link to iCloud yet")

// linked says why this device cannot join, by what the home device said. alone:
// iCloud's document has no history.
func linked(a synchome.Answer, alone bool) error {
	switch {
	case !alone, a.Link == synchome.LinkYou:
		return nil
	case a.Link == synchome.LinkNone:
		return errNoLink
	}
	return synchome.ErrLinked
}

// due is what holds once iCloud has the document that Join returned.
type due struct {
	Version string               `json:"version"`
	State   policysync.LinkState `json:"state"`
}

// links are all that this link remembers.
func (k *kept) links() (all []*policysync.LinkState) {
	all = append(all, k.Link)
	if k.Sent != nil {
		all = append(all, k.Sent.Link)
	}
	if k.Due != nil {
		all = append(all, &k.Due.State)
	}
	return all
}

// Joined is what comes of Join.
type Joined struct {
	// Doc is what iCloud should have now, not sealed; nil: it has that already.
	Doc []byte
	// Version names it, for Arrived. Another Join has another one, also of the
	// same document in iCloud.
	Version string
}

// look hears of the home device's document.
func (s *Sync) look(ctx context.Context) (again bool, err error) {
	s.mu.Lock()
	gen, tag, alone := s.gen, s.heard.Tag, s.kept.Alone
	client, err := s.reach()
	s.mu.Unlock()
	if err != nil {
		return false, err
	}
	a, err := client.Get(ctx, tag, 0)
	if err != nil {
		return false, err
	}
	s.hear(gen, a)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return true, nil
	}
	if err = linked(a, alone); err == nil {
		err = s.stuck.err // of the last Join
	}
	// Then only a change helps, or the app.
	s.stuck.now, s.stuck.until = err != nil, time.Now().Add(stuckWait)
	return false, err
}

// TakeLink makes this device the one that goes on while iCloud's document has no
// history. over is the name of the one that is it now (View.LinkName), as the
// person was asked; else synchome.ErrLinked.
func (s *Sync) TakeLink(ctx context.Context, over string) error {
	s.mu.Lock()
	gen := s.gen
	client, err := s.reach()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	a, err := client.SetLink(ctx, over)
	if err == nil {
		s.hear(gen, a)
	}
	if err == nil || errors.Is(err, synchome.ErrLinked) {
		s.round(ctx) // for the View
	}
	return err
}

// DropLink says at the home device that this one is not that any more, if it can
// be reached: another one can take its place in any case.
func (s *Sync) DropLink(ctx context.Context) {
	if client, err := s.Client(); err == nil && s.o.Link {
		if err := client.DropLink(ctx); err != nil {
			s.o.Logf("sync: %v", err)
		}
	}
}

// Join makes the home device's document and cloud, that of iCloud (not sealed),
// the same. The home device has it when this returns; the app puts Doc in iCloud,
// on top of the one that it gave, and says so (Arrived). If that did not work, or
// something changed there meanwhile, it joins again with what is there then. saved
// are the ids of the tunnels in its vault, which only the app can open. anew:
// what this device cannot open at the home device is replaced.
func (s *Sync) Join(ctx context.Context, cloud []byte, saved []string, anew bool) (*Joined, error) {
	if !s.o.Link {
		return nil, errors.New("this device is not a link to iCloud")
	}
	var out *Joined
	err := s.rounds(ctx, func(ctx context.Context) (again bool, err error) {
		out, again, err = s.join(ctx, cloud, saved, anew)
		return again, err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Sync) join(ctx context.Context, data []byte, saved []string, anew bool) (_ *Joined, again bool, err error) {
	s.mu.Lock()
	k, gen := s.kept, s.gen
	client, err := s.reach()
	s.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	var a synchome.Answer
	cannot := func(err error) (*Joined, bool, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.gen == gen {
			s.stuck.tag, s.stuck.err = cmp.Or(a.Tag, s.heard.Tag), err
		}
		return nil, false, err
	}
	in := policysync.Link{Saved: saved, Safe: k.Keys, Anew: anew, Device: cmp.Or(k.Writer, newID()), NewID: newID}
	if err := s.caught(func() (err error) { in.Cloud, err = policysync.Read(data); return err }); err != nil {
		return cannot(err)
	}
	if a, err = client.Get(ctx, "", 0); err != nil {
		return nil, false, err
	}
	s.hear(gen, a)
	alone := in.Cloud.History == nil
	if k.Alone != alone && !s.keep(gen, func(k *kept) { k.Alone = alone }, nil, &err) {
		return nil, err == nil, err
	}
	if err := linked(a, alone); err != nil {
		return nil, false, err
	}
	if k.Link != nil {
		in.State = *k.Link
	}
	if k.Due != nil && k.Due.State.IsFor(in.Cloud) {
		in.State = k.Due.State // it had arrived
	}
	key := ""
	if a.Doc != nil {
		if in.Home, key, err = s.open(k.Keys, a.Doc); err != nil && (!anew || errors.Is(err, policysync.ErrNewer)) {
			return cannot(err)
		}
		if k.Sent != nil && k.Sent.Link != nil && k.Sent.Sum == sumOf(a.Doc) {
			in.State = *k.Sent.Link
		} else if a.Line != k.Line {
			in.State = policysync.LinkState{}
			if in.Home != nil && k.Line != "" {
				in.Home.History = nil // an earlier copy was put back
			}
		}
	}
	in.Line = a.Line
	// Also what was only sent: nobody may count like that twice.
	for _, was := range k.links() {
		if was != nil {
			in.State.Counted = max(in.State.Counted, was.Counted)
		}
	}
	var l *policysync.Linked
	if err := s.caught(func() (err error) { l, err = in.Do(); return err }); err != nil {
		return cannot(err)
	}
	tag, line, used, keys := a.Tag, a.Line, key, k.Keys
	if l.HomeChanged {
		used, keys = k.sealWith(key)
		var doc []byte
		if err := s.caught(func() (err error) { doc, err = keys.SealDoc(l.Home, used); return err }); err != nil {
			return cannot(err)
		}
		// Before it is sent, also the key that it is sealed with, and what the
		// person should know: the answer may get lost.
		if !s.keep(gen, func(k *kept) { k.Keys, k.Writer, k.Sent = keys, in.Device, &sent{Sum: sumOf(doc), Link: &l.Half} }, l.Notices, &err) {
			return nil, err == nil, err
		}
		as := synchome.AsLink
		if alone {
			as = synchome.AsOnlyLink
		}
		info, err := client.Put(ctx, a.Tag, doc, as)
		if errors.Is(err, synchome.ErrTooLarge) {
			return cannot(err)
		}
		if err != nil {
			return nil, errors.Is(err, synchome.ErrChanged), err
		}
		tag, line, a.Info = info.Tag, info.Line, info
		a.Link, a.LinkName = synchome.LinkYou, ""
	}
	out := &Joined{}
	if l.CloudChanged {
		out.Version = newID()
		if out.Doc, err = l.Cloud.Data(); err != nil {
			return nil, false, err
		}
	}
	if !s.keep(gen, func(k *kept) {
		k.Link, k.Tag, k.Line, k.Used, k.Keys, k.Writer, k.Sent, k.Due = &l.Half, tag, line, used, keys, in.Device, nil, nil
		if l.CloudChanged {
			k.Due = &due{out.Version, l.Done}
		} else {
			k.Link = &l.Done
		}
	}, l.Notices, &err) {
		return nil, err == nil, err
	}
	s.hear(gen, a)
	s.finished(gen)
	return out, false, nil
}

// Arrived says that iCloud has the document that Join returned with this version.
func (s *Sync) Arrived(version string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bad != nil {
		return s.bad
	}
	k := s.kept
	if k.Due == nil || k.Due.Version != version {
		return nil // another round knows better
	}
	k.Link, k.Due, k.Alone = &k.Due.State, nil, false // a link always gives it a history
	if err := k.save(s.o.Path); err != nil {
		return err
	}
	s.kept = k
	return nil
}
