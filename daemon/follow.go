package daemon

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/rules"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/follow"
)

// Following a router: a profile of this device has the policies of a saved
// router that apply to the device, and keeps up with them (package follow
// has the messages, followfit.go what the policies become here). The
// router's owner allows the device once, and whether it may also change the
// policies there.
//
// Only an answer signed with the router's saved key changes anything here.
// Without one (away with no tunnel to the router, taken off the router's
// list) the device keeps the policies it has.

// followFile is added to the configuration's path for the followStore.
const followFile = ".follow"

// followStore is that file: this device's key for following, and the
// routers it follows. It is not changed once others can see it.
type followStore struct {
	Key     []byte               `json:"key,omitempty"` // Ed25519 seed
	Name    string               `json:"name,omitempty"`
	Routers map[string]*followed `json:"routers,omitempty"`
}

func readFollowStore(path string) (*followStore, error) {
	s := &followStore{}
	if path != "" {
		b, err := os.ReadFile(path + followFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err == nil && json.Unmarshal(b, s) != nil {
			// A damaged file must not keep the person from saving the
			// settings: the policies stay as their own.
			s = &followStore{}
		}
	}
	for k, f := range s.Routers {
		if f == nil {
			delete(s.Routers, k)
		}
	}
	return s, nil
}

func (s *followStore) write(path string) error {
	if path == "" {
		return nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	path += followFile
	tmp, err := os.CreateTemp(filepath.Dir(path), ".snake-*.follow") // readable by its owner only
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// saved saves the store with next as what is followed, together with a
// configuration (save), and returns it. The store's file is written first:
// an id it has for a policy that is not there yet does no harm, a followed
// policy it does not know would stay for good.
func (s *followStore) saved(path string, next map[string]*followed, save func() error) (*followStore, error) {
	if len(s.Routers)+len(next) == 0 || reflect.DeepEqual(s.Routers, next) {
		return s, save()
	}
	n := *s
	n.Routers = next
	if err := n.write(path); err != nil {
		return s, err
	}
	if err := save(); err != nil {
		s.write(path)
		return s, err
	}
	return &n, nil
}

// follows is the Daemon's side.
type follows struct {
	// mu is held for moments only: Status waits for it.
	mu sync.Mutex
	// store is what the file has (nil: not read yet). Who replaces it
	// holds Daemon.cfgMu too, so with that it does not change.
	store *followStore
	// next is what is followed once the configuration that is being saved
	// is (nil: the same as now). Daemon.cfgMu guards it.
	next map[string]*followed
	// current: that configuration was made from the one as it is (see
	// fit). Daemon.cfgMu guards it.
	current bool
	// asks is what goes on with each router, by key.
	asks    map[string]*followAsk
	looking bool // lookFollows is at it
	gen     int  // counts followsAgain
}

// followAsk is what the device keeps about a router while it runs.
type followAsk struct {
	one    chan struct{} // holds a value during a request: the router takes them by their number
	cancel func()        // ends the request on its way
	memory follow.Memory
	turn   string // for the next change
	rev    string // of the last answer, also when it is not used
	next   time.Time
	wait   time.Duration
	err    string // why the last request got no answer
	// wanted: the person asked to follow the router, and it goes on until
	// the answer or until. Only then does following begin.
	wanted  bool
	far     bool // a computer that manages this one asked: followed.Far
	until   time.Time
	waiting bool   // awaitOwner is at it
	state   string // FollowView.State of a router that is not followed; "" none
}

const (
	// followEvery is how often a router is asked away from its network, and
	// followGap at least the time between two looks.
	followEvery = 10 * time.Minute
	followGap   = 10 * time.Second
	followWait  = 10 * time.Minute // for the router's owner
)

var followPoll = 3 * time.Second // while waiting for the owner

// storeLocked is the store; one that cannot be read is an error, and stays
// as it is. d.follow.mu is held.
func (d *Daemon) storeLocked() (*followStore, error) {
	if d.follow.store == nil {
		s, err := readFollowStore(d.path)
		if err != nil {
			return nil, err
		}
		d.follow.store = s
	}
	return d.follow.store, nil
}

func (d *Daemon) followStore() (*followStore, error) {
	d.follow.mu.Lock()
	defer d.follow.mu.Unlock()
	return d.storeLocked()
}

func (d *Daemon) askLocked(key string) *followAsk {
	a := d.follow.asks[key]
	if a == nil {
		if d.follow.asks == nil {
			d.follow.asks = map[string]*followAsk{}
		}
		a = &followAsk{one: make(chan struct{}, 1)}
		d.follow.asks[key] = a
	}
	return a
}

// stop ends what goes on with a router that is no longer followed, or that
// the person does not want to follow after all. follows.mu is held.
func (a *followAsk) stop() {
	a.wanted, a.state, a.err, a.rev, a.turn = false, "", "", "", ""
	if a.cancel != nil {
		a.cancel()
	}
}

// ending: Close began, and the files are another's (Offline) from then on.
// Asked with d.cfgMu held, which Close waits for.
func (d *Daemon) ending() bool { return d.life.ctx().Err() != nil }

// changeStore changes what does not touch the configuration. change says
// whether it is worth writing.
func (d *Daemon) changeStore(change func(*followStore) bool) error {
	d.cfgMu.Lock()
	defer d.cfgMu.Unlock()
	s, err := d.followStore()
	if err != nil {
		return err
	}
	if d.ending() {
		return errStopped
	}
	n := *s
	n.Routers = cloneFollowed(s.Routers)
	if change(&n) {
		if err := n.write(d.path); err != nil {
			return err
		}
	}
	d.follow.mu.Lock()
	d.follow.store = &n
	d.follow.mu.Unlock()
	return nil
}

// saveFollowed checks and saves cfg with the followed policies in place. It
// returns what was saved (cfg itself if that is as it was) and the store
// that goes with it. d.cfgMu is held.
func (d *Daemon) saveFollowed(cfg *config.Config) (*config.Config, *followStore, error) {
	next, current := d.follow.next, d.follow.current
	d.follow.next, d.follow.current = nil, false
	s, err := d.followStore()
	if err != nil {
		return nil, nil, err
	}
	if d.ending() {
		return nil, nil, errStopped
	}
	if next == nil {
		next = s.Routers
	}
	out, next := fit(cfg, next, current, false)
	if sameConfig(out, cfg) {
		out = cfg
	}
	s, err = s.saved(d.path, next, func() error {
		if err := check(out, d.path, d.asn.prefixes, d.logf); err != nil {
			return clashes(out, err)
		}
		return out.Save(d.path)
	})
	return out, s, err
}

// savedLocked has the store that goes with the saved configuration take
// effect. What could not be used may fit the new settings. d.cfgMu is held.
func (d *Daemon) savedLocked(s *followStore) {
	d.follow.mu.Lock()
	defer d.follow.mu.Unlock()
	for key := range d.follow.store.Routers {
		if s.Routers[key] == nil {
			d.askLocked(key).stop()
		}
	}
	d.follow.store = s
	for key, f := range s.Routers {
		if f.Problem != "" {
			a := d.askLocked(key)
			a.rev, a.next = "", time.Time{}
		}
	}
}

// changeFollowed changes what is followed, and the configuration (a copy)
// if need be, and applies it. A change that makes no difference to the
// configuration does not touch the tunnels.
func (d *Daemon) changeFollowed(change func(*config.Config, map[string]*followed) error) error {
	return d.takeFollowed(change, nil)
}

// takeFollowed is changeFollowed; accepts says of the changed ones whether
// redirect: rules are used at once (fit).
func (d *Daemon) takeFollowed(change func(*config.Config, map[string]*followed) error, accepts func(*config.Config, map[string]*followed) bool) error {
	_, err := d.changeConfig(func() (*config.Config, error) {
		if d.ending() {
			return nil, errStopped
		}
		d.mu.Lock()
		now := d.latestLocked()
		d.mu.Unlock()
		cfg, err := copyConfig(now)
		if err != nil {
			return nil, err
		}
		s, err := d.followStore()
		if err != nil {
			return nil, err
		}
		next := cloneFollowed(s.Routers)
		if accepts != nil && cfg.MITM.AcceptIncoming {
			// What the settings lack of the other routers is not accepted.
			// One of them has gone: change finds what there is, as ever.
			if c, n := fit(cfg, next, false, false); len(n) == len(next) {
				cfg, next = c, n
			} else {
				accepts = nil
			}
		}
		if err := change(cfg, next); err != nil {
			return nil, err
		}
		out, fitted := fit(cfg, next, false, accepts != nil && accepts(cfg, next))
		func() {
			defer caught(d.logf, "checking the router's policies", &err)
			err = followable(out, now)
		}()
		if err != nil {
			return nil, err
		}
		if !sameConfig(out, now) {
			d.follow.next = fitted
			return out, nil
		}
		if s, err = s.saved(d.path, fitted, func() error { return nil }); err != nil {
			return nil, err
		}
		d.savedLocked(s)
		return nil, nil
	})
	return err
}

// followable reports what keeps a configuration with a router's policies
// from being used. now is the one before: they must not make it larger than
// an app can send back, or it could not be changed any more.
func followable(cfg, now *config.Config) error {
	if err := errors.Join(cfg.ValidateAfter(now), rules.CheckSize(cfg)); err != nil {
		return clashes(cfg, err)
	}
	b, err := json.Marshal(cfg)
	if err != nil || len(b) <= configMax*3/4 {
		return err
	}
	if old, err := json.Marshal(now); err == nil && len(b) > len(old) {
		return errors.New("the router's policies have too many rules for this device")
	}
	return nil
}

func copyConfig(c *config.Config) (*config.Config, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	out := config.Default()
	return out, json.Unmarshal(b, out)
}

func sameConfig(a, b *config.Config) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}

// followClient reaches a saved router: on its network, or through the
// device's tunnel that ends at it.
func (d *Daemon) followClient(cfg *config.Config, key string) (*router.Client, error) {
	saved, ok := cfg.SavedRouter(key)
	if !ok {
		return nil, errors.New("this router is not saved")
	}
	d.mu.Lock()
	var cl *router.Client
	if d.home.State == HomeAt && d.home.Key == key && d.seen != nil {
		cl = d.seen.client
	}
	tun := d.tunnels[saved.Tunnel]
	d.mu.Unlock()
	if cl != nil {
		return cl, nil
	}
	if addr, ok := d.routerAddr(key); ok && saved.Tunnel != "" && tun != nil {
		return router.New(addr, func(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
			return tun.DialContext(ctx, network, dst.String())
		}), nil
	}
	return nil, errors.New("the router cannot be reached: join its network first")
}

// askRouter asks the router once for its policies, and takes them over when
// it answers with them. edit (nil: none) is a change to make there. It
// returns the router's word (follow.OK, ...). The router has to be followed,
// or the person to want it (followAsk.wanted).
func (d *Daemon) askRouter(ctx context.Context, key string, edit *follow.Edit) (state string, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(d.life.ctx(), cancel)()
	d.follow.mu.Lock()
	a := d.askLocked(key)
	d.follow.mu.Unlock()
	select {
	case a.one <- struct{}{}:
		defer func() { <-a.one }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	cl, err := d.followClient(d.Config(), key)
	if err != nil {
		return "", err
	}
	s, err := d.followStore()
	if err != nil {
		return "", err
	}
	if len(s.Key) != ed25519.SeedSize {
		_, k, err := ed25519.GenerateKey(nil)
		if err == nil {
			err = d.changeStore(func(s *followStore) bool {
				if len(s.Key) == ed25519.SeedSize {
					return false // another router's request was first
				}
				s.Key = k.Seed()
				return true
			})
		}
		if err != nil {
			return "", err
		}
	}

	d.follow.mu.Lock()
	s = d.follow.store
	f := s.Routers[key]
	if f == nil && !a.wanted {
		d.follow.mu.Unlock()
		return "", errNotFollowed
	}
	a.cancel = cancel
	device, name, gen := ed25519.NewKeyFromSeed(s.Key), deviceName(s.Name), d.follow.gen
	m, rev, turn := a.memory, a.rev, a.turn
	if f == nil {
		rev = ""
	} else if rev == "" && f.Scripts {
		rev = f.Rev
	}
	d.follow.mu.Unlock()

	var rep follow.Reply
	var ans *follow.Answer
	for range 2 { // the second time with the router's own numbers
		q, open, err := follow.Ask(device, key, name, m, rev, turn, edit)
		if err != nil {
			return "", err
		}
		m = q.Memory()
		d.follow.mu.Lock()
		a.memory = m // also when no answer comes: no number is used twice
		d.follow.mu.Unlock()
		if rep, err = cl.Follow(ctx, q); err != nil {
			return "", err
		}
		if ans, err = open(rep); err != nil {
			return "", err
		}
		if rep.State != follow.Again {
			break
		}
		m = rep.Memory
	}
	if rep.State == follow.Again {
		return "", errors.New("the router did not take the request: try again")
	}
	d.follow.mu.Lock()
	a.turn = ""
	if ans != nil {
		a.turn = ans.Turn
	}
	d.follow.mu.Unlock()
	if err = d.heard(key, rep.State, ans); err != nil && !errors.As(err, new(errUnusable)) {
		return rep.State, err
	}
	if ans != nil {
		// Policies that cannot be used are not sent again and again.
		d.follow.mu.Lock()
		if d.follow.gen == gen {
			a.rev = ans.Rev
		}
		d.follow.mu.Unlock()
	}
	if err != nil {
		return rep.State, err
	}
	if ans != nil && ans.Problem != "" {
		return rep.State, errors.New(ans.Problem)
	}
	return rep.State, nil
}

// heard takes over what the router answered.
func (d *Daemon) heard(key, state string, ans *follow.Answer) error {
	now := time.Now().Truncate(time.Second)
	s, err := d.followStore()
	if err != nil {
		return err
	}
	f := s.Routers[key]
	if ans == nil || ans.Policies == nil || f != nil && ans.Rev == f.Rev && f.Problem == "" && f.Scripts {
		// Nothing for the configuration.
		if f == nil {
			d.follow.mu.Lock()
			if a := d.askLocked(key); a.wanted {
				a.state, a.wanted = state, state == follow.Waiting
			}
			d.follow.mu.Unlock()
			return nil
		}
		return d.changeStore(func(s *followStore) bool {
			f := s.Routers[key]
			if f == nil {
				return false
			}
			was := *f
			f.State, f.Checked = state, now
			if ans != nil && ans.Rev == f.Rev && f.Scripts {
				f.Problem = ""
			}
			return f.State != was.State || f.Problem != was.Problem
		})
	}
	err = d.takeFollowed(func(cfg *config.Config, m map[string]*followed) error {
		if _, ok := cfg.SavedRouter(key); !ok {
			return errors.New("this router is not saved")
		}
		f := m[key]
		if f == nil {
			// The person may have stopped it meanwhile.
			d.follow.mu.Lock()
			a := d.askLocked(key)
			wanted, far := a.wanted, a.far
			d.follow.mu.Unlock()
			if !wanted {
				return errNotFollowed
			}
			f = &followed{Far: far}
			m[key] = f
		}
		f.Rev, f.Policies, f.State, f.Problem, f.Checked, f.Changed = ans.Rev, ans.Policies.Whole(), state, "", now, now
		f.Scripts = true
		f.heardOwn()
		return nil
	}, func(cfg *config.Config, m map[string]*followed) bool { return cfg.MITM.AcceptIncoming && !m[key].Far })
	d.follow.mu.Lock()
	a := d.askLocked(key)
	if a.wanted {
		a.wanted, a.state = false, ""
		if err != nil {
			a.state, a.err = FollowEnded, err.Error()
		}
	}
	d.follow.mu.Unlock()
	if err != nil && !errors.Is(err, errNotFollowed) {
		// The policies it has stay in use.
		d.logf("policies of the router: %v", err)
		kept := d.changeStore(func(s *followStore) bool {
			f := s.Routers[key]
			if f != nil {
				f.State, f.Checked, f.Problem = state, now, err.Error()
			}
			return f != nil
		})
		if kept == nil {
			err = errUnusable{err}
		}
	}
	return err
}

// deviceName is what the router's owner sees.
func deviceName(own string) string {
	name := follow.CleanName(own)
	if name == "" {
		name, _ = os.Hostname()
		name = follow.CleanName(strings.TrimSuffix(name, ".local"))
	}
	return cmp.Or(name, "Snake app")
}

// lookFollows asks the followed routers that are due, in the background: the
// router of this network (home, "": none is saved) at each look, others through the tunnel to them.
func (d *Daemon) lookFollows(cfg *config.Config, home string) {
	_, paused := d.eng.Paused()
	d.mu.Lock()
	idle := d.offline || d.closed
	d.mu.Unlock()
	d.follow.mu.Lock()
	defer d.follow.mu.Unlock()
	s, err := d.storeLocked()
	if err != nil || idle || d.follow.looking {
		return
	}
	var due []string
	for key, f := range s.Routers {
		saved, ok := cfg.SavedRouter(key)
		// Refused: it is asked again when the person says so.
		if !ok || f.State == follow.Refused || time.Now().Before(d.askLocked(key).next) || key != home && (saved.Tunnel == "" || paused) {
			continue
		}
		due = append(due, key)
	}
	if len(due) == 0 {
		return
	}
	d.follow.looking = true
	gen := d.follow.gen
	go func() {
		for _, key := range due {
			d.lookFollow(key, key == home)
		}
		d.follow.mu.Lock()
		d.follow.looking = false
		again := d.follow.gen != gen
		d.follow.mu.Unlock()
		if again {
			d.kickHome()
		}
	}()
}

func (d *Daemon) lookFollow(key string, home bool) {
	d.follow.mu.Lock()
	gen := d.follow.gen
	d.follow.mu.Unlock()
	var err error
	func() {
		defer caught(d.logf, "following a router", &err)
		_, err = d.askRouter(d.life.ctx(), key, nil)
	}()
	d.follow.mu.Lock()
	defer d.follow.mu.Unlock()
	a := d.askLocked(key)
	a.err = ""
	if err != nil && !errors.Is(err, errNotFollowed) {
		a.err = err.Error()
	}
	if d.follow.gen != gen {
		return // on another network by now
	}
	wait := followEvery
	if home {
		wait = followGap
	}
	if err == nil {
		a.wait = 0
	} else {
		a.wait = min(max(2*a.wait, askRetry), followEvery)
		wait = a.wait
	}
	a.next = time.Now().Add(wait)
}

// followsAgain makes every followed router due, one whose last policies
// could not be used too.
func (d *Daemon) followsAgain() {
	d.follow.mu.Lock()
	defer d.follow.mu.Unlock()
	d.follow.gen++
	for _, a := range d.follow.asks {
		a.next, a.wait, a.rev = time.Time{}, 0, ""
	}
}

// Follow asks a saved router whether this device may follow its policies,
// and goes on asking for a while when its owner has not decided. name is
// what the owner sees ("": the computer's).
func (d *Daemon) Follow(ctx context.Context, key, name string) error {
	s, err := d.followStore()
	if err == nil && name != "" && s.Name != name {
		err = d.changeStore(func(s *followStore) bool { s.Name = name; return true })
	}
	if err != nil {
		return err
	}
	d.follow.mu.Lock()
	a := d.askLocked(key)
	a.wanted, a.far, a.err, a.until = true, control.ForController(ctx), "", time.Now().Add(followWait)
	d.follow.mu.Unlock()
	state, err := d.askRouter(ctx, key, nil)
	d.follow.mu.Lock()
	defer d.follow.mu.Unlock()
	if !a.wanted && state == "" {
		return nil // stopped meanwhile
	}
	if state != follow.Waiting {
		if !a.waiting {
			a.wanted = false
		}
		return err
	}
	if !a.waiting {
		a.waiting = true
		go d.awaitOwner(key)
	}
	return err
}

// awaitOwner asks until the router's owner decided, the time is over or the
// person stops it.
func (d *Daemon) awaitOwner(key string) {
	ctx := d.life.ctx()
	for {
		d.follow.mu.Lock()
		a := d.askLocked(key)
		if a.wanted && !time.Now().Before(a.until) {
			a.wanted, a.state = false, FollowEnded
		}
		if !a.wanted {
			a.waiting = false
			d.follow.mu.Unlock()
			return
		}
		d.follow.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(followPoll):
		}
		var state string
		var err error
		func() {
			defer caught(d.logf, "following a router", &err)
			state, err = d.askRouter(ctx, key, nil)
		}()
		d.follow.mu.Lock()
		if a.wanted {
			a.err = ""
			if err != nil {
				a.err = err.Error()
			}
			// A router followed before says so in its followed.State.
			a.wanted = state != follow.OK && state != follow.Refused
		}
		d.follow.mu.Unlock()
	}
}

// StopFollowing ends following a router, or waiting for its owner. The
// policies stay as the person's own, or go (remove).
func (d *Daemon) StopFollowing(key string, remove bool) error {
	d.follow.mu.Lock()
	if a := d.follow.asks[key]; a != nil {
		a.stop()
	}
	d.follow.mu.Unlock()
	return d.changeFollowed(stopFollowing(key, remove))
}

func stopFollowing(key string, remove bool) func(*config.Config, map[string]*followed) error {
	return func(cfg *config.Config, m map[string]*followed) error {
		f := m[key]
		if f == nil {
			return nil
		}
		if remove {
			f.remove(cfg, key, findAll(cfg, m)[key])
		}
		delete(m, key)
		return nil
	}
}

// SetFollowTunnels sets what the router's tunnels are on this device.
func (d *Daemon) SetFollowTunnels(key string, tunnels map[string]string) error {
	return d.changeFollowed(setFollowTunnels(key, tunnels))
}

func setFollowTunnels(key string, tunnels map[string]string) func(*config.Config, map[string]*followed) error {
	return func(cfg *config.Config, m map[string]*followed) error {
		f := m[key]
		if f == nil {
			return errNotFollowed
		}
		// Those of policies that are left out were not shown.
		shown := map[string]bool{}
		for _, p := range f.shown().Policies {
			for _, t := range p.Tunnels {
				shown[t.ID] = true
			}
		}
		was := f.Tunnels
		f.Tunnels = map[string]string{}
		for theirs, choice := range was {
			if !shown[theirs] {
				f.Tunnels[theirs] = choice
			}
		}
		for theirs, choice := range tunnels {
			if _, ok := cfg.Tunnel(choice); choice != "" && choice != followVia && choice != followBlock && !ok {
				return errors.New("this tunnel is not on this device any more")
			}
			if choice != "" {
				f.Tunnels[theirs] = choice
			}
		}
		return nil
	}
}

// MakeOwn makes a followed policy, by its id here, the person's own: instead
// of the router's, or beside it (keep), which is switched off then.
func (d *Daemon) MakeOwn(id int, keep bool) error {
	return d.changeFollowed(func(cfg *config.Config, m map[string]*followed) error { return makeOwn(cfg, m, id, keep) })
}

// BringBack has a policy of the router, by its id there, follow again after
// MakeOwn. The person's own stays.
func (d *Daemon) BringBack(key string, id int) error { return d.changeFollowed(bringBack(key, id)) }

func bringBack(key string, id int) func(*config.Config, map[string]*followed) error {
	return func(_ *config.Config, m map[string]*followed) error {
		f := m[key]
		if f == nil {
			return errNotFollowed
		}
		delete(f.Own, id)
		return nil
	}
}

var errNotFollowed = errors.New("this device does not follow that router")

// errEdited is a change made from a policy that is not as it was.
var errEdited = errors.New("the policy was changed on the router meanwhile: look at it again and redo the change")

// EditFollowed has the router change one of its policies, and takes over
// what the router then has. base is the followed policy as the person saw it,
// want as it is to be: only the difference is changed.
func (d *Daemon) EditFollowed(ctx context.Context, base, want config.Policy) error {
	s, err := d.followStore() // before the configuration: what is older then is refused
	if err != nil {
		return err
	}
	cfg := d.Config()
	i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == want.ID })
	if i < 0 || cfg.Policies[i].From == nil || base.ID != want.ID {
		return errNotFollowed
	}
	now := cfg.Policies[i]
	f := s.Routers[now.From.Router]
	if f == nil {
		return errNotFollowed
	}
	if e, err := f.edit(cfg, now, base); err != nil || !e.Base.Same(e.New) {
		return errEdited
	}
	base.From = now.From
	e, err := f.edit(cfg, base, want)
	if err != nil || e.Base.Same(e.New) {
		return err
	}
	// A turn for the change, and whether the router still lets it.
	if state, err := d.askRouter(ctx, now.From.Router, nil); err != nil {
		return err
	} else if state != follow.OK {
		return errors.New("the router does not let this device follow its policies any more")
	}
	if control.ForController(ctx) {
		// First: the answer may be lost, and the change come with the next.
		there := false
		if err := d.changeStore(func(s *followStore) bool {
			f := s.Routers[now.From.Router]
			if there = f != nil; !there || f.Far {
				return false
			}
			f.Far = true
			return true
		}); err != nil {
			return err
		} else if !there {
			return errNotFollowed
		}
	}
	_, err = d.askRouter(ctx, now.From.Router, &e)
	return err
}

// FollowView is one router the device follows, or asked to.
type FollowView struct {
	Router string `json:"router"` // its key
	// Profile is the id of the profile with its policies; 0 while the
	// router's owner has not decided.
	Profile int `json:"profile,omitempty"`
	// State is FollowOK, FollowWaiting (the owner has not decided), FollowRefused or,
	// after waiting in vain, FollowEnded.
	State string `json:"state"`
	// Problem is why the router was not reached, or its policies are not
	// used.
	Problem string `json:"problem,omitempty"`
	// MayEdit: the router takes changes of its policies from this device.
	MayEdit bool      `json:"may_edit,omitempty"`
	Checked time.Time `json:"checked,omitzero"` // the router answered
	Changed time.Time `json:"changed,omitzero"` // its policies changed
}

// FollowDetail is all there is to show of it.
type FollowDetail struct {
	FollowView
	// Others counts the router's policies that are for other devices.
	Others int `json:"others,omitempty"`
	// Tunnels are the tunnels its policies use.
	Tunnels  []FollowTunnel `json:"tunnels"`
	Policies []FollowNote   `json:"policies"`
	// Own are its policies that the person made their own here (MakeOwn),
	// which can be brought back.
	Own []FollowOwn `json:"own,omitempty"`
}

// FollowOwn is a policy of the router that is left out here.
type FollowOwn struct {
	ID   int    `json:"id"` // the router's
	Name string `json:"name"`
}

// FollowTunnel is a tunnel of the router and what it is on this device.
type FollowTunnel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Choice is the person's: a tunnel's id here, "/via" (through the
	// router), "/block", or "" for the device's tunnel of the same name.
	// Now is what that comes to.
	Choice string `json:"choice"`
	Now    string `json:"now"`
}

// FollowNote says what of a policy is not here as on the router.
type FollowNote struct {
	ID    int      `json:"id"` // here
	Notes []string `json:"notes"`
	// KillForced: its kill switch is on here because a tunnel of it is not
	// on this device, so it cannot be changed from here.
	KillForced bool `json:"kill_forced,omitempty"`
}

// FollowInfo is the answer of GET /v1/follow.
type FollowInfo struct {
	// Name and Code are what the router's page shows of this device. Code is
	// "" before it asked a router.
	Name    string         `json:"name"`
	Code    string         `json:"code,omitempty"`
	Follows []FollowDetail `json:"follows"`
}

// What FollowView.State says.
const (
	FollowOK      = follow.OK
	FollowWaiting = follow.Waiting
	FollowRefused = follow.Refused
	FollowEnded   = "ended"
)

func (s *followStore) views(cfg *config.Config, asks map[string]*followAsk) []FollowView {
	var out []FollowView
	for _, r := range cfg.Routers {
		f, a := s.Routers[r.Key], asks[r.Key]
		if f == nil && (a == nil || a.state == "") {
			continue
		}
		v := FollowView{Router: r.Key}
		if f != nil {
			v.Profile, v.State, v.Problem, v.MayEdit, v.Checked, v.Changed = f.Profile, f.State, f.Problem, f.Policies.MayEdit && f.State == follow.OK, f.Checked, f.Changed
		} else {
			v.State = a.state
		}
		if a != nil && a.err != "" {
			v.Problem = cmp.Or(v.Problem, a.err)
		}
		out = append(out, v)
	}
	return out
}

func (s *followStore) info(cfg *config.Config, asks map[string]*followAsk) FollowInfo {
	in := FollowInfo{Name: deviceName(s.Name), Follows: []FollowDetail{}}
	if len(s.Key) == ed25519.SeedSize {
		in.Code = follow.Code(base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(s.Key).Public().(ed25519.PublicKey)))
	}
	for _, v := range s.views(cfg, asks) {
		x := FollowDetail{FollowView: v, Tunnels: []FollowTunnel{}, Policies: []FollowNote{}}
		if f := s.Routers[v.Router]; f != nil {
			saved, _ := cfg.SavedRouter(v.Router)
			x.Others = f.Policies.Others
			for _, rp := range f.Policies.Policies {
				if f.Own[rp.ID] != nil {
					x.Own = append(x.Own, FollowOwn{rp.ID, rp.Name})
					continue
				}
				if n, kill := f.notes(cfg, saved, rp), f.killForced(cfg, saved, rp); len(n) > 0 || kill {
					x.Policies = append(x.Policies, FollowNote{f.IDs[rp.ID], n, kill})
				}
				for _, t := range rp.Tunnels {
					if !slices.ContainsFunc(x.Tunnels, func(o FollowTunnel) bool { return o.ID == t.ID }) {
						choice := f.Tunnels[t.ID]
						if _, ok := cfg.Tunnel(choice); !ok && choice != followVia && choice != followBlock {
							choice = "" // that tunnel was deleted
						}
						x.Tunnels = append(x.Tunnels, FollowTunnel{t.ID, cmp.Or(t.Name, t.ID), choice, f.tunnel(cfg, saved, t)})
					}
				}
			}
		}
		in.Follows = append(in.Follows, x)
	}
	return in
}

// followViews is Status.Follows for the configuration cfg.
func (d *Daemon) followViews(cfg *config.Config) []FollowView {
	d.follow.mu.Lock()
	defer d.follow.mu.Unlock()
	s, err := d.storeLocked()
	if err != nil {
		return nil
	}
	return s.views(cfg, d.follow.asks)
}

// Following is what the device follows, in full.
func (d *Daemon) Following() (FollowInfo, error) {
	cfg := d.Config()
	d.follow.mu.Lock()
	defer d.follow.mu.Unlock()
	s, err := d.storeLocked()
	if err != nil {
		return FollowInfo{}, err
	}
	return s.info(cfg, d.follow.asks), nil
}

// Offline: what needs no router works.

// Following is what the device follows.
func (o *Offline) Following() (FollowInfo, error) {
	cfg := o.Config()
	s, err := readFollowStore(o.path)
	if err != nil {
		return FollowInfo{}, err
	}
	return s.info(cfg, nil), nil
}

// errUnusable is why the policies that a router sent cannot be used, which
// followed.Problem says too.
type errUnusable struct{ error }

var errStopped = errors.New("routing is stopped")

// Follow and EditFollowed ask a router, as nothing does while nothing is
// routed.
func (o *Offline) Follow(context.Context, string, string) error { return errStopped }
func (o *Offline) EditFollowed(context.Context, config.Policy, config.Policy) error {
	return errStopped
}

// StopFollowing is Daemon's.
func (o *Offline) StopFollowing(key string, remove bool) error {
	return o.changeFollowed(stopFollowing(key, remove))
}

// SetFollowTunnels is Daemon's.
func (o *Offline) SetFollowTunnels(key string, tunnels map[string]string) error {
	return o.changeFollowed(setFollowTunnels(key, tunnels))
}

// MakeOwn is Daemon's.
func (o *Offline) MakeOwn(id int, keep bool) error {
	return o.changeFollowed(func(cfg *config.Config, m map[string]*followed) error { return makeOwn(cfg, m, id, keep) })
}

// BringBack is Daemon's.
func (o *Offline) BringBack(key string, id int) error { return o.changeFollowed(bringBack(key, id)) }

func (o *Offline) changeFollowed(change func(*config.Config, map[string]*followed) error) error {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	cfg, err := config.Load(o.path)
	if err != nil {
		return err
	}
	s, err := readFollowStore(o.path)
	if err != nil {
		return err
	}
	next := cloneFollowed(s.Routers)
	if err := change(cfg, next); err != nil {
		return err
	}
	return o.saveLocked(cfg, s, next)
}

// saveLocked checks and saves cfg with what is followed. settingsMu is held.
func (o *Offline) saveLocked(cfg *config.Config, s *followStore, next map[string]*followed) error {
	cfg, next = fit(cfg, next, false, false)
	_, err := s.saved(o.path, next, func() error {
		if err := check(cfg, o.path, o.asn.prefixes, o.log.Logf); err != nil {
			return err
		}
		return cfg.Save(o.path)
	})
	if err == nil {
		o.Devices.Changed()
	}
	return err
}

// followRoutes serves:
//
//	GET  /v1/follow          -> FollowInfo
//	POST /v1/follow          {"router":"key","name":"optional"} asks the router
//	POST /v1/follow/stop     {"router","remove"} the policies stay as the person's own, or go
//	POST /v1/follow/tunnels  {"router","tunnels":{"the router's id":"FollowTunnel.Choice"}}
//	POST /v1/follow/edit     {"base": a followed policy as it was read, "policy": as it is to be} changes it on the router
//	POST /v1/follow/own      {"id": a followed policy's here, "keep"} makes it the person's own, beside the router's if keep; one from the middle is then tried before or after all of the router's
//	POST /v1/follow/back     {"router","id": FollowOwn.ID} has it follow again
//
// Each POST answers with the status.
func followRoutes(mux *http.ServeMux, d api) {
	mux.HandleFunc("GET /v1/follow", func(w http.ResponseWriter, r *http.Request) {
		in, err := d.Following()
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, in)
	})
	type question struct {
		Router  string            `json:"router"`
		Name    string            `json:"name"`
		Remove  bool              `json:"remove"`
		Tunnels map[string]string `json:"tunnels"`
		Base    config.Policy     `json:"base"`
		Policy  config.Policy     `json:"policy"`
		ID      int               `json:"id"`
		Keep    bool              `json:"keep"`
	}
	post := func(path string, do func(context.Context, question) error) {
		mux.HandleFunc("POST /v1/follow"+path, func(w http.ResponseWriter, r *http.Request) {
			body, ok := readConfig(w, r)
			if !ok {
				return
			}
			var q question
			err := json.Unmarshal(body, &q)
			if err == nil {
				err = do(r.Context(), q)
			}
			if err != nil {
				fail(w, refusedCode(err), err.Error())
				return
			}
			writeJSON(w, statusFor(r, d))
		})
	}
	post("", func(ctx context.Context, q question) error { return d.Follow(ctx, q.Router, q.Name) })
	post("/stop", func(_ context.Context, q question) error { return d.StopFollowing(q.Router, q.Remove) })
	post("/tunnels", func(_ context.Context, q question) error { return d.SetFollowTunnels(q.Router, q.Tunnels) })
	post("/own", func(_ context.Context, q question) error { return d.MakeOwn(q.ID, q.Keep) })
	post("/back", func(_ context.Context, q question) error { return d.BringBack(q.Router, q.ID) })
	post("/edit", func(ctx context.Context, q question) error { return d.EditFollowed(ctx, q.Base, q.Policy) })
}
