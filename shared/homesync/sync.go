// Package homesync keeps the policies of this device the same as those of the
// person's other devices, through a home device (package synchome): when it does
// that, what it remembers, and what the apps show of it. What becomes of the
// policies is up to policysync.
package homesync

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/policysync"
	"github.com/irisariuan/snake-core/shared/synchome"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
)

// Shorter in tests.
var (
	// changeWait is from a change here to the round that shares it, so that
	// quick changes go together.
	changeWait = 3 * time.Second
	// idleWait is between two rounds when nothing says that there is a change,
	// and the longest between two tries; the first comes after retryWait.
	idleWait  = 5 * time.Minute
	retryWait = 5 * time.Second
	// watchWait is how long one question for a change waits.
	watchWait = 25 * time.Second
	// stuckWait is how long what this device could not use is not tried again,
	// unless something changes.
	stuckWait = 30 * time.Minute
)

const (
	// tries is how often a round begins again because something changed.
	tries     = 8
	mostNotes = 20
)

var (
	// ErrMoved is what Options.Save returns when the settings changed since
	// they were read.
	ErrMoved = errors.New("the settings changed meanwhile")
	// ErrNoHome: this device does not sync through a home device.
	ErrNoHome = errors.New("this device does not sync yet: connect it to your home device first")
	// ErrHasHome: it does already.
	ErrHasHome = errors.New("this device syncs already: disconnect it from its home device first")
	errOff     = errors.New("the sync is switched off")
	errBusy    = errors.New("the other devices or this one keep changing something: the next try comes by itself")
	errClosed  = errors.New("the sync has ended")
)

// Options of a Sync.
type Options struct {
	// Path is its file (Path), with keys: on Windows only the folder keeps
	// others from reading it.
	Path string
	// Read is the settings as they are saved, and a name for this version of
	// them. Its error goes to the log, so it says nothing of what is in them.
	Read func() (*config.Config, string, error)
	// Save saves settings that were made from the version with this name, and
	// returns the name of the new one. ErrMoved: there is another one already.
	Save func(c *config.Config, over string) (string, error)
	// Dial connects to the home device at its address. Where that does not lead
	// to it, Away (nil: there is no other way) does it through a tunnel.
	Dial func(ctx context.Context, home control.Computer) (net.Conn, error)
	Away func(ctx context.Context, home control.Computer, t synchome.Tunnels) (net.Conn, error)
	// Watch keeps a connection to the home device, to hear of a change at once.
	// Not where that costs a battery: then it asks every few minutes.
	Watch bool
	// Link: this device joins the home device's document with that of iCloud,
	// and leaves its settings alone: without Read and Save. See link.go.
	Link bool
	// Logf must not get what the policies are about: it does not.
	Logf func(string, ...any)
	// Caught is deferred where policies are read and joined, and makes a panic
	// there an error (nil: it stays one): on a phone the process has the VPN.
	Caught func(logf func(string, ...any), what string, err *error)
}

// Note is something that the person should know (policysync.Notice).
type Note struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
	policysync.Notice
}

// Problems that need the person (View.Needs).
const (
	// NeedsKey: another device has to hand over its key. Or the person begins
	// anew with what is on this device.
	NeedsKey = "key"
	// NeedsNew: what is there is not encrypted or cannot be read: only
	// beginning anew helps.
	NeedsNew = "new"
	// NeedsPairing: the home device does not let this device in any more.
	NeedsPairing = "pairing"
	// NeedsUpdate: another device has a newer version of Snake.
	NeedsUpdate = "update"
	// NeedsLink: an older app wrote what is in iCloud, so that only one device can
	// be the link, and this one is not (View.LinkName is). Only of one with
	// Options.Link.
	NeedsLink = "link"
)

// View is what the apps show.
type View struct {
	// Home is the home device's name, "" if there is none.
	Home string `json:"home"`
	Addr string `json:"addr,omitempty"`
	On   bool   `json:"on"`
	// Busy: a round is under way.
	Busy bool `json:"busy"`
	// HasKey: this device can open what is there, and hand over its key.
	HasKey bool `json:"has_key"`
	// Last is when a round went through, Problem why the last one did not, and
	// Needs what the person can do about it, if only they can.
	Last    time.Time `json:"last,omitzero"`
	Problem string    `json:"problem,omitempty"`
	Needs   string    `json:"needs,omitempty"`
	// KeyFrom is another device that waits to hand over its key.
	KeyFrom string `json:"key_from,omitempty"`
	// LinkName is another device that the home device names as the link to iCloud.
	LinkName string `json:"link_name,omitempty"`
	// OwnSwitches: which policies are on is up to this device, and OwnDNS: so
	// are the encrypted DNS settings.
	OwnSwitches bool `json:"own_switches,omitempty"`
	OwnDNS      bool `json:"own_dns,omitempty"`
	// Tunnels are the ones that the devices share. Not of one with Options.Link.
	Tunnels *Tunnels `json:"tunnels,omitempty"`
	// Waiting: this device is a link that may go on, and the app is to join what is in
	// iCloud with what is at the home device.
	Waiting bool   `json:"waiting,omitempty"`
	Notes   []Note `json:"notes"`
	// FileError: the file could not be read; nothing is synced or changed.
	FileError string `json:"file_error,omitempty"`
}

// Sync is this device's part. All its methods can be called at any time.
type Sync struct {
	o    Options
	ctx  context.Context
	stop context.CancelFunc
	kick chan struct{}
	runs sync.WaitGroup

	one chan struct{} // full during a round

	mu   sync.Mutex
	kept kept
	bad  error
	// gen goes up with each choice of the person and each other home device: a
	// round that began before has to look again.
	gen     int
	client  *synchome.Client
	busy    bool
	problem error
	// tunnels is why the last round left the tunnels out.
	tunnels error
	heard   synchome.Answer // the last one, without its Doc
	// settled is where both sides are the same; no tag: not known.
	settled struct{ tag, version string }
	// stuck is what this device cannot use, and why: until one of the two
	// changes, or the person chooses something, it is not read again.
	stuck struct {
		tag, version string
		err          error
		until        time.Time
		// now: it is why the last round failed.
		now bool
	}
	// anew: the next round puts what is here in the place of what it cannot open.
	anew bool
	soon *time.Timer
}

// New reads the file. Nothing goes on until Start.
func New(o Options) *Sync {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Caught == nil {
		o.Caught = func(func(string, ...any), string, *error) {}
	}
	s := &Sync{o: o, kick: make(chan struct{}, 1), one: make(chan struct{}, 1)}
	s.ctx, s.stop = context.WithCancel(context.Background())
	if s.kept, s.bad = load(o.Path); s.bad != nil {
		o.Logf("sync: %v", s.bad)
	}
	return s
}

// Start syncs from now on, until Close.
func (s *Sync) Start() { s.runs.Go(s.run) }

// Close ends it. A round that has saved something finishes what goes with it.
func (s *Sync) Close() {
	s.stop()
	s.mu.Lock()
	if s.soon != nil {
		s.soon.Stop()
	}
	s.mu.Unlock()
	s.runs.Wait()
	s.one <- struct{}{} // one that an app asked for has ended
	defer func() { <-s.one }()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hangUp()
}

// Changed says that the settings of this device changed.
func (s *Sync) Changed() {
	if !s.o.Link {
		s.after(changeWait)
	}
}

// NetworkChanged says that the home device may be reached another way now.
func (s *Sync) NetworkChanged() {
	s.mu.Lock()
	s.hangUp()
	s.mu.Unlock()
	s.after(changeWait)
}

func (s *Sync) after(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil || s.kept.Home == nil || s.kept.Off {
		return
	}
	if s.soon != nil {
		s.soon.Stop()
	}
	s.soon = time.AfterFunc(d, s.now)
}

// now has run begin a round.
func (s *Sync) now() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Sync) run() {
	wait := retryWait
	for s.ctx.Err() == nil {
		err := s.round(s.ctx)
		pause := time.Duration(0) // for a word
		switch {
		case errors.Is(err, ErrNoHome) || errors.Is(err, errOff):
		case s.o.Watch && (err == nil || s.isStuck()):
			if s.watch() == nil {
				wait = retryWait
				continue
			}
			pause = wait
		case err == nil:
			wait, pause = retryWait, idleWait
		default:
			pause = wait
		}
		if s.pause(pause) {
			wait = retryWait
		} else {
			wait = min(2*wait, idleWait)
		}
	}
}

// isStuck: only a change on either side helps.
func (s *Sync) isStuck() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stuck.now
}

// pause waits for a word (true), or d; 0: only for a word.
func (s *Sync) pause(d time.Duration) bool {
	var late <-chan time.Time
	if d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		late = t.C
	}
	select {
	case <-s.kick:
		return true
	case <-late:
	case <-s.ctx.Done():
	}
	return false
}

// watch returns once there is a change on either side, or why it cannot tell.
func (s *Sync) watch() error {
	for {
		wait := watchWait
		s.mu.Lock()
		if s.stuck.now {
			wait = min(wait, time.Until(s.stuck.until))
		}
		tag, link, gen := s.heard.Tag, s.heard.Link, s.gen
		c, err := s.reach()
		s.mu.Unlock()
		if err != nil {
			return err
		}
		if wait <= 0 {
			return nil // time for another try
		}
		wait = (wait + time.Second - 1).Truncate(time.Second) // it is asked in seconds
		ctx, stop := context.WithCancel(s.ctx)
		kicked, done := false, make(chan struct{})
		go func() {
			defer close(done)
			select {
			case <-s.kick:
				kicked = true
				stop()
			case <-ctx.Done():
			}
		}()
		began := time.Now()
		a, err := c.Get(ctx, tag, wait)
		stop()
		<-done
		if kicked {
			return nil
		}
		if err != nil {
			return err
		}
		s.hear(gen, a)
		if a.Tag != tag || s.o.Link && a.Link != link {
			return nil
		}
		if time.Since(began) < wait/2 {
			return errors.New("the home device does not wait for a change")
		}
	}
}

// hear notes what the home device said to a call that began at gen.
func (s *Sync) hear(gen int, a synchome.Answer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return
	}
	a.Doc = nil
	s.heard = a
	if s.kept.Tunnels != a.Tunnels {
		k := s.kept
		k.Tunnels = a.Tunnels
		if k.save(s.o.Path) == nil { // else with the next answer
			s.kept = k
		}
	}
}

// reach is the client of the home device. s.mu is held.
func (s *Sync) reach() (*synchome.Client, error) {
	switch {
	case s.bad != nil:
		return nil, s.bad
	case s.kept.Home == nil:
		return nil, ErrNoHome
	case s.kept.Off:
		return nil, errOff
	case s.ctx.Err() != nil:
		return nil, errClosed
	}
	if s.client == nil {
		home := *s.kept.Home
		conf, err := home.TLS()
		if err != nil {
			return nil, err
		}
		ways := []func(context.Context) (net.Conn, error){func(ctx context.Context) (net.Conn, error) { return s.o.Dial(ctx, home) }}
		if s.o.Away != nil {
			ways = append(ways, func(ctx context.Context) (net.Conn, error) {
				s.mu.Lock()
				t := s.kept.Tunnels
				s.mu.Unlock()
				return s.o.Away(ctx, home, t)
			})
		}
		s.client = synchome.NewClient(conf, ways...)
	}
	return s.client, nil
}

// hangUp has the next call connect anew. s.mu is held.
func (s *Sync) hangUp() {
	if s.client != nil {
		s.client.Close()
		s.client = nil
	}
}

// View is how it goes.
func (s *Sync) View() View {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.kept
	v := View{
		On: k.Home != nil && !k.Off, Busy: s.busy, HasKey: k.Used != "", Last: k.Last, LinkName: s.heard.LinkName, KeyFrom: s.heard.KeyFrom,
		OwnSwitches: k.OwnSwitches, OwnDNS: k.OwnDNS, Notes: append([]Note{}, k.Notes...),
	}
	if s.o.Link && v.On && linked(s.heard, k.Alone) == nil {
		v.Waiting = (k.Link == nil || k.Due != nil || k.Tag != s.heard.Tag) && (s.stuck.err == nil || s.stuck.tag != s.heard.Tag)
	}
	if k.Home != nil {
		v.Home, v.Addr = k.Home.Name, k.Home.Addr
	}
	if k.Home != nil && !s.o.Link {
		t := k.tunnels()
		if s.tunnels != nil && t.On {
			t.Problem = s.tunnels.Error()
		}
		v.Tunnels = &t
	}
	if s.bad != nil {
		v.FileError = s.bad.Error()
	}
	if s.problem != nil && v.On {
		v.Problem, v.Needs = s.problem.Error(), needs(s.problem)
		v.HasKey = v.HasKey && v.Needs != NeedsKey
	}
	return v
}

func needs(err error) string {
	switch {
	case errors.Is(err, policysync.ErrNoKey):
		return NeedsKey
	case errors.Is(err, policysync.ErrInTheOpen), errors.Is(err, errUnreadable), errors.Is(err, policysync.ErrTunnelsClosed):
		return NeedsNew
	case errors.Is(err, synchome.ErrNotHere):
		return NeedsPairing
	case errors.Is(err, policysync.ErrNewer):
		return NeedsUpdate
	case errors.Is(err, synchome.ErrLinked), errors.Is(err, errNoLink):
		return NeedsLink
	}
	return ""
}

// errUnreadable is an ErrUnreadable of the document as a whole, which no later
// round mends.
var errUnreadable = errors.New("what the devices share is damaged")

// change changes what is kept, by a choice of the person.
func (s *Sync) change(do func(*kept) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bad != nil {
		return s.bad
	}
	k := s.kept
	if err := do(&k); err != nil {
		return err
	}
	if err := k.save(s.o.Path); err != nil {
		return err
	}
	s.kept = k
	s.gen++
	s.settled.tag = ""
	s.stuck.err = nil
	return nil
}

// Connect begins to sync through the home device that this one paired with
// (synchome.Client, snakeypair.JoinSync). If it is the one that this device has,
// which let it in no more, the sync goes on with what is kept here.
func (s *Sync) Connect(home control.Computer) error {
	err := s.change(func(k *kept) error {
		if k.Home != nil && !auth.PinsEqual(k.Home.Pin, home.Pin) {
			return ErrHasHome
		}
		if k.Home == nil {
			*k = kept{}
		}
		k.Home, k.Off = &home, false
		return nil
	})
	if err != nil {
		return err
	}
	s.forgetHeard()
	s.now()
	return nil
}

// Home is the home device this one is paired with; false: none.
func (s *Sync) Home() (control.Computer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kept.Home == nil {
		return control.Computer{}, false
	}
	return *s.kept.Home, true
}

// Disconnect ends the sync here. The policies stay, on this device and on the
// others. The keys go: if no other device has them, what is at the home device
// cannot be opened any more.
func (s *Sync) Disconnect() error {
	s.mu.Lock()
	s.bad = nil // it is written anew
	s.mu.Unlock()
	err := s.change(func(k *kept) error {
		*k = kept{}
		return nil
	})
	if err == nil {
		s.forgetHeard()
	}
	return err
}

func (s *Sync) forgetHeard() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.heard, s.problem, s.tunnels, s.anew = synchome.Answer{}, nil, nil, false
	s.hangUp()
}

// Set switches the sync on or off. What this device knows stays, so it goes on
// from there.
func (s *Sync) Set(on bool) error { return s.choose(func(k *kept) { k.Off = !on }) }

// SetAddr says where the home device is now, with or without the port.
func (s *Sync) SetAddr(addr string) error {
	s.mu.Lock()
	home := s.kept.Home
	s.mu.Unlock()
	if home == nil {
		return ErrNoHome
	}
	_, port, _ := net.SplitHostPort(home.Addr)
	at, err := control.Address(addr, port)
	if err != nil {
		return err
	}
	return s.choose(func(k *kept) {
		h := *k.Home
		h.Addr = at
		k.Home = &h
		s.hangUp()
	})
}

func (s *Sync) choose(do func(*kept)) error {
	err := s.change(func(k *kept) error {
		if k.Home == nil {
			return ErrNoHome
		}
		do(k)
		return nil
	})
	if err == nil {
		s.now()
	}
	return err
}

// ClearNotes: the person read them.
func (s *Sync) ClearNotes() error {
	return s.change(func(k *kept) error {
		k.Notes = nil
		return nil
	})
}

// Key is the key, to be handed over to another device: only one that opened or
// sealed what is there.
func (s *Sync) Key() (policysync.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kept.Home == nil {
		return policysync.Key{}, ErrNoHome
	}
	i := slices.IndexFunc(s.kept.Keys, func(k policysync.Key) bool { return k.ID == s.kept.Used })
	if i < 0 || errors.Is(s.problem, policysync.ErrNoKey) {
		return policysync.Key{}, policysync.ErrNoKey
	}
	return s.kept.Keys[i], nil
}

// TakeKey has this device use the key that another one handed over.
func (s *Sync) TakeKey(key policysync.Key) error {
	return s.choose(func(k *kept) {
		k.Keys = append(policysync.Keys{key}, slices.DeleteFunc(slices.Clone(k.Keys), func(x policysync.Key) bool { return x.ID == key.ID })...)
		k.Used = ""
	})
}

// Client is the home device's, to hand over a key.
func (s *Sync) Client() (*synchome.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reach()
}

// Now syncs, also what this device could not use before, and returns once both
// sides are the same or it failed.
func (s *Sync) Now(ctx context.Context) error {
	s.mu.Lock()
	if !s.o.Link { // that has nothing to try again by itself
		s.stuck.err, s.settled.tag = nil, ""
	}
	s.mu.Unlock()
	err := s.round(ctx)
	if err != nil {
		s.now() // so that the loop knows, and tries again
	}
	return err
}

// Anew puts what this device has in the place of what it cannot open at the home
// device. The other devices keep what they have, but need this one's key.
func (s *Sync) Anew(ctx context.Context) error {
	s.mu.Lock()
	s.anew = true
	s.mu.Unlock()
	err := s.Now(ctx)
	s.mu.Lock()
	s.anew = false // the person says it each time
	s.mu.Unlock()
	return err
}

// round makes both sides the same, and says so in the View. For a link it only
// looks.
func (s *Sync) round(ctx context.Context) error {
	if s.o.Link {
		return s.rounds(ctx, s.look)
	}
	return s.rounds(ctx, s.try)
}

func (s *Sync) rounds(ctx context.Context, try func(context.Context) (again bool, err error)) error {
	select {
	case s.one <- struct{}{}:
		defer func() { <-s.one }()
	case <-ctx.Done(): // another round takes long
		return ctx.Err()
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	defer context.AfterFunc(s.ctx, stop)()
	s.mu.Lock()
	_, err := s.reach()
	gen := s.gen
	s.busy = err == nil
	s.mu.Unlock()
	if err != nil {
		return err
	}
	asked := ctx
	s.mu.Lock()
	s.stuck.now = false
	s.mu.Unlock()
	for range tries {
		var again bool
		if again, err = try(ctx); !again {
			break
		}
		err = errBusy
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.busy = false
	if s.ctx.Err() != nil {
		return errClosed
	}
	if err != nil && asked.Err() != nil { // the app went away: no word about the sync
		return err
	}
	if s.kept.Home == nil || s.kept.Off {
		return err
	}
	if s.gen == gen || err == nil {
		if (err == nil) != (s.problem == nil) || err != nil && err.Error() != s.problem.Error() {
			if err != nil {
				s.o.Logf("sync: %v", logged(err))
			} else {
				s.o.Logf("sync: it works again")
			}
		}
		s.problem = err
	}
	return err
}

// try is one round. again: something changed meanwhile.
func (s *Sync) try(ctx context.Context) (again bool, err error) {
	s.mu.Lock()
	k, gen, settled, stuck, anew := s.kept, s.gen, s.settled, s.stuck, s.anew
	client, err := s.reach()
	s.mu.Unlock()
	if err != nil {
		return false, err
	}
	cfg, version, err := s.o.Read()
	if err != nil {
		return false, err
	}
	if stuck.err != nil && stuck.version == version && time.Now().Before(stuck.until) {
		settled.tag, settled.version = stuck.tag, version
	} else {
		stuck.err = nil
	}
	var a synchome.Answer
	if settled.tag != "" && settled.version == version {
		// Only whether there is another one.
		if a, err = client.Get(ctx, settled.tag, 0); err != nil {
			return false, err
		}
		if a.Tag == settled.tag {
			s.hear(gen, a)
			if stuck.err == nil {
				s.finished(gen)
				return false, nil
			}
			s.mu.Lock()
			s.stuck.now = s.gen == gen
			s.mu.Unlock()
			return false, stuck.err
		}
	} else if a, err = client.Get(ctx, "", 0); err != nil {
		return false, err
	}
	s.hear(gen, a)
	cannot := func(err error) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.gen == gen {
			s.stuck.tag, s.stuck.version, s.stuck.err, s.stuck.until = a.Tag, version, err, time.Now().Add(stuckWait)
			s.stuck.now = true
		}
		return err
	}
	in := policysync.Round{Config: cfg, State: k.State, OwnSwitches: k.OwnSwitches, OwnDNS: k.OwnDNS, Removing: k.Said.Removing, Taking: k.Said.Taking,
		Wished: k.Tunnel.wished(), Shares: k.Tunnel.Shares, NewID: newID, History: true, Line: a.Line}
	opened := ""
	if a.Doc != nil {
		in.Cloud, opened, err = s.open(k.Keys, a.Doc)
		if err != nil && (!anew || errors.Is(err, policysync.ErrNewer)) {
			return false, cannot(err)
		}
		if k.Sent != nil && k.Sent.Sum == sumOf(a.Doc) {
			in.State = k.Sent.State // it had arrived
			if k.Sent.Removed != "" {
				k.Tunnel.Removing = false
			}
		} else if a.Line != k.Line {
			// Not what this device last saw: nothing was deleted from it. What
			// stands for what, and which tunnels are shared, goes on. Tunnels that
			// were taken out since can be there again: who put the copy back did
			// that, and they stay sealed.
			was := in.State
			in.State = policysync.State{Links: was.Links, Picked: was.Picked, Vault: was.Vault, Saved: was.Saved, Device: was.Device, Counted: was.Counted, Own: was.Own}
		}
	}
	in.State = k.Tunnel.with(in.State, k.Paused)
	// The tunnels are sealed with the same key as all.
	used, keys := k.sealWith(opened)
	in.Key, in.Safe = used, keys
	ended := in.Cloud.TunnelsRemoved(in.State)
	if ended {
		in.State.Vault = nil
	}
	removing, removed := k.Tunnel.Removing && in.Cloud.HasTunnels(), ""
	// None are to be taken out, or they were out already: what is there now is
	// another device's, or nothing.
	out := in.Cloud != nil && !removing
	if removing {
		removed = in.Cloud.VaultID(keys)
		removing = k.Sent == nil || k.Sent.Removed == "" || k.Sent.Removed == removed
		out = !removing
	}
	if !removing {
		removed = ""
	} else {
		in.Cloud = in.Cloud.RemoveTunnels()
	}
	in.State.Here = slices.Concat(in.State.Here, k.Said.Staying)
	var r *policysync.Result
	if err := s.caught(func() (err error) { r, err = in.Do(); return err }); err != nil {
		return false, cannot(err)
	}
	switch {
	case removing && !r.Uploads:
		// The round knew no difference.
		r.Uploads = true
		r.Doc.Count++
	case k.Tunnel.Removing && a.Doc != nil && in.Cloud == nil && !r.Doc.HasTunnels():
		// What is there could not be opened, and is replaced.
		r.Doc = r.Doc.RemoveTunnels()
	}
	if ended {
		r.Notices = append(r.Notices, policysync.Notice{Kind: policysync.TunnelsRemoved})
		r.Pulled.Saved, r.Done.Saved = nil, nil
	}
	if !same(cfg, r.Config) {
		s.mu.Lock()
		moved := s.gen != gen
		s.mu.Unlock()
		if moved {
			return true, nil
		}
		now, err := s.o.Save(r.Config, version)
		if errors.Is(err, ErrMoved) {
			return true, nil
		}
		if err != nil {
			return false, cannot(refusal{err})
		}
		version = now
	}
	uploads := r.Uploads && (a.Doc != nil || !r.Doc.Empty())
	if !uploads {
		keys = k.Keys // one made now is for nothing
	}
	pulled := func(k *kept) {
		k.State, k.Tag, k.Line, k.Sent, k.Keys = r.Pulled, a.Tag, a.Line, nil, keys
		if k.Tunnel.Fresh {
			k.Paused = nil
		}
		k.Tunnel = k.Tunnel.pulled(r)
		if out {
			k.Tunnel.Removing = false // Sent, which tells it, may be replaced now
		}
		if ended {
			k.Tunnel.Wishes = nil
		}
		if opened != "" {
			k.Used = opened
		}
	}
	line := a.Line
	var doc []byte
	if uploads {
		if err := s.caught(func() (err error) { doc, err = keys.SealDoc(r.Doc, used); return err }); err != nil {
			return false, cannot(err)
		}
	}
	// Before it is sent, also the key that it is sealed with.
	if !s.keep(gen, func(k *kept) {
		pulled(k)
		if uploads {
			k.Sent = &sent{Sum: sumOf(doc), State: r.Done, Removed: removed}
		}
	}, r.Notices, &err) {
		return err == nil, err
	}
	tag := a.Tag
	if uploads {
		info, err := client.Put(ctx, a.Tag, doc, synchome.AsDevice)
		if errors.Is(err, synchome.ErrTooLarge) {
			return false, cannot(err)
		}
		if err != nil {
			return errors.Is(err, synchome.ErrChanged), err
		}
		tag, line, a.Info = info.Tag, info.Line, info
	}
	if !s.keep(gen, func(k *kept) {
		k.State, k.Tag, k.Line, k.Sent, k.Said = r.Done, tag, line, nil, policysync.Choices{}
		k.Tunnel = k.Tunnel.done(r)
		if uploads {
			k.Used = used
		}
	}, nil, &err) {
		return err == nil, err
	}
	s.mu.Lock()
	if s.gen == gen {
		s.settled.tag, s.settled.version, s.anew, s.tunnels = tag, version, false, r.VaultProblem
	}
	s.mu.Unlock()
	s.hear(gen, a)
	s.finished(gen)
	return false, nil
}

// open opens the home device's document, and says with which key.
func (s *Sync) open(keys policysync.Keys, doc []byte) (d *policysync.Doc, key string, err error) {
	err = s.caught(func() (err error) { d, key, err = keys.OpenDoc(doc); return err })
	if errors.Is(err, policysync.ErrUnreadable) || errors.Is(err, policysync.ErrOlder) {
		err = errUnreadable
	}
	return d, key, err
}

// sealWith is the key (its id) for a document that was sealed with key ("":
// there is none), and all keys to keep with it.
func (k kept) sealWith(key string) (string, policysync.Keys) {
	keys := k.Keys
	if key = cmp.Or(key, k.Used); key == "" {
		if len(keys) == 0 {
			// The first device of the person makes it.
			keys = policysync.Keys{policysync.NewKey()}
		}
		key = keys[0].ID
	}
	return key, keys
}

func (s *Sync) caught(do func() error) (err error) {
	defer s.o.Caught(s.o.Logf, "sync", &err)
	return do()
}

// refusal is why this device did not take the policies. It may name them.
type refusal struct{ error }

func (r refusal) Error() string { return errRefused.Error() + ": " + r.error.Error() }

var errRefused = errors.New("this device refused the policies of the others")

// logged is err as the log may have it.
func logged(err error) error {
	if _, ok := err.(refusal); ok {
		return errRefused
	}
	return err
}

// keep saves what is kept with a change of the round that began at gen. false:
// the person chose something else meanwhile, or *err says why not.
func (s *Sync) keep(gen int, do func(*kept), notices []policysync.Notice, err *error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return false
	}
	k := s.kept
	do(&k)
	if len(notices) > 0 {
		var notes []Note
		for _, n := range notices {
			notes = append(notes, Note{ID: newID(), At: time.Now().UTC(), Notice: n})
		}
		notes = append(notes, slices.DeleteFunc(slices.Clone(k.Notes), func(old Note) bool {
			return slices.ContainsFunc(notices, func(n policysync.Notice) bool { return sameNotice(n, old.Notice) })
		})...)
		k.Notes = notes[:min(len(notes), mostNotes)]
	}
	if *err = k.save(s.o.Path); *err != nil {
		return false
	}
	s.kept = k
	return true
}

// finished: both sides are the same.
func (s *Sync) finished(gen int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen == gen {
		s.stuck.err = nil
		s.kept.Last = time.Now().UTC() // on disk with the next change
	}
}

func sameNotice(a, b policysync.Notice) bool {
	return a.Kind == b.Kind && a.Name == b.Name && a.Copy == b.Copy && slices.Equal(a.Names, b.Names)
}

func same(a, b *config.Config) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}
