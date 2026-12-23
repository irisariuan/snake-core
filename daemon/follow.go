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

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/rules"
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
// routers it follows.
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

// saveFollowed checks and saves cfg with the followed policies in place, and
// returns what was saved: cfg itself if that is as it was. d.cfgMu is held.
func (d *Daemon) saveFollowed(cfg *config.Config) (*config.Config, error) {
	d.follow.mu.Lock()
	defer d.follow.mu.Unlock()
	next := d.follow.next
	d.follow.next = nil
	s, err := d.storeLocked()
	if err != nil {
		return nil, err
	}
	if next == nil {
		next = s.Routers
	}
	saved := cfg
	err = s.fitted(d.path, cfg, next, func(out *config.Config) error {
		if !sameConfig(out, cfg) {
			saved = out
		}
		if err := check(saved, d.asn.prefixes, d.logf); err != nil {
			return err
		}
		return saved.Save(d.path)
	})
	return saved, err
}

// fitted saves cfg with the followed policies in place: save is called with
// it. The file of what is followed is written first: an id it has for a
// policy that is not there yet does no harm, a followed policy it does not
// know would stay for good.
func (s *followStore) fitted(path string, cfg *config.Config, states map[string]*followed, save func(*config.Config) error) error {
	out, next := fit(cfg, states)
	old := s.Routers
	if reflect.DeepEqual(old, next) || len(old)+len(next) == 0 {
		return save(out)
	}
	s.Routers = next
	err := s.write(path)
	if err == nil {
		if err = save(out); err == nil {
			return nil
		}
	}
	s.Routers = old
	s.write(path)
	return err
}

// follows is the Daemon's side.
type follows struct {
	mu    sync.Mutex
	store *followStore // nil: not read yet
	// next is what is followed once the configuration that is being saved
	// is (nil: the same as now). Daemon.cfgMu guards it.
	next map[string]*followed
	// asks is what goes on with each router, by key.
	asks map[string]*followAsk
	// one request at a time: the router takes them by their number.
	one     sync.Mutex
	looking bool // lookFollows is at it
}

// followAsk is what the device keeps about a router while it runs.
type followAsk struct {
	memory follow.Memory
	turn   string // for the next change
	rev    string // of the last answer, also when it is not used
	next   time.Time
	wait   time.Duration
	err    string // why the last look got no answer
	// until is when the device stops waiting for the router's owner; state
	// is what the router said then.
	until   time.Time
	waiting bool // awaitOwner is at it
	state   string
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

func (d *Daemon) askLocked(key string) *followAsk {
	a := d.follow.asks[key]
	if a == nil {
		if d.follow.asks == nil {
			d.follow.asks = map[string]*followAsk{}
		}
		a = &followAsk{}
		d.follow.asks[key] = a
	}
	return a
}

// changeFollowed changes what is followed, and the configuration (a copy)
// if need be, and applies it. A change that makes no difference to the
// configuration does not touch the tunnels.
func (d *Daemon) changeFollowed(change func(*config.Config, map[string]*followed) error) error {
	_, err := d.changeConfig(func() (*config.Config, error) {
		d.mu.Lock()
		now, closed := d.latestLocked(), d.closed
		d.mu.Unlock()
		if closed {
			return nil, errors.New("routing is stopped")
		}
		cfg, err := copyConfig(now)
		if err != nil {
			return nil, err
		}
		d.follow.mu.Lock()
		defer d.follow.mu.Unlock()
		s, err := d.storeLocked()
		if err != nil {
			return nil, err
		}
		next := cloneFollowed(s.Routers)
		if err := change(cfg, next); err != nil {
			return nil, err
		}
		out, fitted := fit(cfg, next)
		if err := errors.Join(out.Validate(), rules.CheckSize(out)); err != nil {
			return nil, err
		}
		if sameConfig(out, now) {
			old := s.Routers
			s.Routers = fitted
			if err := s.write(d.path); err != nil {
				s.Routers = old
				return nil, err
			}
			return nil, nil
		}
		d.follow.next = next
		return cfg, nil
	})
	return err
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

// errRefused is a change the router did not make.
type errRefused struct{ why string }

func (e errRefused) Error() string { return e.why }

// askRouter asks the router once for its policies and takes them over, when
// it answers with them. edit (nil: none) is a change to make there. It returns the router's word (follow.OK, ...).
//
// still (nil: the person asks) says, once it is its turn, whether the
// request is still wanted: the person may have stopped it meanwhile.
func (d *Daemon) askRouter(ctx context.Context, key string, edit *follow.Edit, still func(*followStore, *followAsk) bool) (state string, err error) {
	d.follow.one.Lock()
	defer d.follow.one.Unlock()
	cl, err := d.followClient(d.Config(), key)
	if err != nil {
		return "", err
	}
	d.follow.mu.Lock()
	s, err := d.storeLocked()
	if err != nil {
		d.follow.mu.Unlock()
		return "", err
	}
	a := d.askLocked(key)
	if still != nil && !still(s, a) {
		d.follow.mu.Unlock()
		return "", nil
	}
	if len(s.Key) != ed25519.SeedSize {
		_, k, err := ed25519.GenerateKey(nil)
		if err == nil {
			s.Key = k.Seed()
			err = s.write(d.path)
		}
		if err != nil {
			s.Key = nil
			d.follow.mu.Unlock()
			return "", err
		}
	}
	device, name, m, rev, turn := ed25519.NewKeyFromSeed(s.Key), deviceName(s.Name), a.memory, a.rev, a.turn
	if f := s.Routers[key]; f == nil {
		rev = ""
	} else if rev == "" {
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
	a.memory, a.turn, a.state = m, "", rep.State
	if ans != nil {
		a.turn, a.rev = ans.Turn, ans.Rev
	}
	d.follow.mu.Unlock()
	if err := d.heard(key, rep.State, ans); err != nil {
		return rep.State, err
	}
	if ans != nil && ans.Problem != "" {
		return rep.State, errRefused{ans.Problem}
	}
	return rep.State, nil
}

// heard takes over what the router answered.
func (d *Daemon) heard(key, state string, ans *follow.Answer) error {
	now := time.Now().Truncate(time.Second)
	d.follow.mu.Lock()
	f := d.follow.store.Routers[key]
	fresh := ans != nil && ans.Policies != nil && (f == nil || ans.Rev != f.Rev || f.Problem != "")
	if !fresh {
		// Nothing for the configuration. The time alone is not worth a write.
		if f != nil {
			f = f.clone()
			changed := f.State != state
			f.State, f.Checked = state, now
			if ans != nil && ans.Rev == f.Rev && f.Problem != "" {
				f.Problem, changed = "", true
			}
			d.follow.store.Routers[key] = f
			if changed {
				d.follow.store.write(d.path)
			}
		}
		d.follow.mu.Unlock()
		return nil
	}
	d.follow.mu.Unlock()
	err := d.changeFollowed(func(cfg *config.Config, m map[string]*followed) error {
		if _, ok := cfg.SavedRouter(key); !ok {
			return errors.New("this router is not saved")
		}
		f := m[key]
		if f == nil {
			f = &followed{}
			m[key] = f
		}
		f.Rev, f.Policies, f.State, f.Problem, f.Checked, f.Changed = ans.Rev, *ans.Policies, state, "", now, now
		return nil
	})
	if err != nil {
		// The policies it has stay in use.
		d.logf("policies of the router: %v", err)
		d.follow.mu.Lock()
		if f := d.follow.store.Routers[key]; f != nil {
			f = f.clone()
			f.State, f.Checked, f.Problem = state, now, err.Error()
			d.follow.store.Routers[key] = f
			d.follow.store.write(d.path)
		}
		d.follow.mu.Unlock()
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
	go func() {
		for _, key := range due {
			d.lookFollow(key, key == home)
		}
		d.follow.mu.Lock()
		d.follow.looking = false
		d.follow.mu.Unlock()
	}()
}

func (d *Daemon) lookFollow(key string, home bool) {
	var err error
	func() {
		defer caught(d.logf, "following a router", &err)
		_, err = d.askRouter(d.life.ctx(), key, nil, func(s *followStore, _ *followAsk) bool { return s.Routers[key] != nil })
	}()
	d.follow.mu.Lock()
	defer d.follow.mu.Unlock()
	a := d.askLocked(key)
	a.err = ""
	wait := followEvery
	if home {
		wait = followGap
	}
	if a.wait = 0; err != nil {
		a.err = err.Error()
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
	for _, a := range d.follow.asks {
		a.next, a.wait, a.rev = time.Time{}, 0, ""
	}
}

// Follow asks a saved router whether this device may follow its policies,
// and goes on asking for a while when its owner has not decided. name is
// what the owner sees ("": the computer's).
func (d *Daemon) Follow(ctx context.Context, key, name string) error {
	if name != "" {
		d.follow.mu.Lock()
		s, err := d.storeLocked()
		if err == nil && s.Name != name {
			s.Name = name
			err = s.write(d.path)
		}
		d.follow.mu.Unlock()
		if err != nil {
			return err
		}
	}
	state, err := d.askRouter(ctx, key, nil, nil)
	if err != nil || state != follow.Waiting {
		return err
	}
	d.follow.mu.Lock()
	a := d.askLocked(key)
	begin := !a.waiting
	a.until, a.waiting = time.Now().Add(followWait), true
	d.follow.mu.Unlock()
	if begin {
		go d.awaitOwner(key)
	}
	return nil
}

// awaitOwner asks until the router's owner decided, the time is over or the
// person stops it.
func (d *Daemon) awaitOwner(key string) {
	ctx := d.life.ctx()
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(followPoll):
		}
		d.follow.mu.Lock()
		a := d.askLocked(key)
		if !time.Now().Before(a.until) {
			a.until, a.waiting = time.Time{}, false
			d.follow.mu.Unlock()
			return
		}
		d.follow.mu.Unlock()
		var state string
		var err error
		func() {
			defer caught(d.logf, "following a router", &err)
			state, err = d.askRouter(ctx, key, nil, func(_ *followStore, a *followAsk) bool { return !a.until.IsZero() })
		}()
		d.follow.mu.Lock()
		a.err = ""
		if err != nil {
			a.err = err.Error()
		}
		if state == follow.OK || state == follow.Refused {
			a.until, a.waiting = time.Time{}, false
			d.follow.mu.Unlock()
			return
		}
		d.follow.mu.Unlock()
	}
}

// StopFollowing ends following a router, or waiting for its owner. The
// policies stay as the person's own, or go (remove).
func (d *Daemon) StopFollowing(key string, remove bool) error {
	d.follow.mu.Lock()
	if a := d.follow.asks[key]; a != nil {
		a.until, a.state, a.err, a.rev, a.turn = time.Time{}, "", "", "", ""
	}
	d.follow.mu.Unlock()
	// After a request that is on its way: its answer would begin it again.
	d.follow.one.Lock()
	defer d.follow.one.Unlock()
	return d.changeFollowed(stopFollowing(key, remove))
}

func stopFollowing(key string, remove bool) func(*config.Config, map[string]*followed) error {
	return func(cfg *config.Config, m map[string]*followed) error {
		f := m[key]
		if f == nil {
			return nil
		}
		if remove { // as when the person deletes the profile
			cfg.Profiles = slices.DeleteFunc(cfg.Profiles, func(p config.Profile) bool { return p.ID == f.Profile })
			return nil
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
		f.Tunnels = map[string]string{}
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

var errNotFollowed = errors.New("this device does not follow that router")

// EditFollowed has the router change one of its policies to want, a policy
// of this device as it is to be, and takes over what the router then has.
func (d *Daemon) EditFollowed(ctx context.Context, want config.Policy) error {
	cfg := d.Config()
	i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == want.ID })
	if i < 0 || cfg.Policies[i].From == nil {
		return errNotFollowed
	}
	now := cfg.Policies[i]
	d.follow.mu.Lock()
	s, err := d.storeLocked()
	var e follow.Edit
	if err == nil {
		if f := s.Routers[now.From.Router]; f == nil {
			err = errNotFollowed
		} else {
			e, err = f.edit(now, want)
		}
	}
	d.follow.mu.Unlock()
	if err != nil || e.Base.Same(e.New) {
		return err
	}
	// A turn for the change, and whether the router still lets it.
	if state, err := d.askRouter(ctx, now.From.Router, nil, nil); err != nil {
		return err
	} else if state != follow.OK {
		return errors.New("the router does not let this device follow its policies any more")
	}
	_, err = d.askRouter(ctx, now.From.Router, &e, nil)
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
		if f == nil && (a == nil || a.state == "" || a.state == follow.OK && a.err == "") {
			continue
		}
		v := FollowView{Router: r.Key}
		if f != nil {
			v.Profile, v.State, v.Problem, v.MayEdit, v.Checked, v.Changed = f.Profile, f.State, f.Problem, f.Policies.MayEdit && f.State == follow.OK, f.Checked, f.Changed
		} else {
			v.State = a.state
			if v.State != follow.Refused && a.until.IsZero() {
				v.State = FollowEnded
			}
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
				if n := f.notes(cfg, saved, rp); len(n) > 0 {
					x.Policies = append(x.Policies, FollowNote{f.IDs[rp.ID], n})
				}
				for _, t := range rp.Tunnels {
					if !slices.ContainsFunc(x.Tunnels, func(o FollowTunnel) bool { return o.ID == t.ID }) {
						x.Tunnels = append(x.Tunnels, FollowTunnel{t.ID, cmp.Or(t.Name, t.ID), f.Tunnels[t.ID], f.tunnel(cfg, saved, t)})
					}
				}
			}
		}
		in.Follows = append(in.Follows, x)
	}
	return in
}

// followViews is Status.Follows.
func (d *Daemon) followViews() []FollowView {
	cfg := d.Config()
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

var errStopped = errors.New("routing is stopped")

// Follow and EditFollowed ask a router, as nothing does while nothing is
// routed.
func (o *Offline) Follow(context.Context, string, string) error      { return errStopped }
func (o *Offline) EditFollowed(context.Context, config.Policy) error { return errStopped }

// StopFollowing is Daemon's.
func (o *Offline) StopFollowing(key string, remove bool) error {
	return o.changeFollowed(stopFollowing(key, remove))
}

// SetFollowTunnels is Daemon's.
func (o *Offline) SetFollowTunnels(key string, tunnels map[string]string) error {
	return o.changeFollowed(setFollowTunnels(key, tunnels))
}

func (o *Offline) changeFollowed(change func(*config.Config, map[string]*followed) error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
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

// saveLocked checks and saves cfg with what is followed. o.mu is held.
func (o *Offline) saveLocked(cfg *config.Config, s *followStore, next map[string]*followed) error {
	return s.fitted(o.path, cfg, next, func(cfg *config.Config) error {
		if err := check(cfg, o.asn.prefixes, o.log.Logf); err != nil {
			return err
		}
		return cfg.Save(o.path)
	})
}

// followRoutes serves:
//
//	GET  /v1/follow          -> FollowInfo
//	POST /v1/follow          {"router":"key","name":"optional"} asks the router
//	POST /v1/follow/stop     {"router","remove"} the policies stay as the person's own, or go
//	POST /v1/follow/tunnels  {"router","tunnels":{"the router's id":"FollowTunnel.Choice"}}
//	POST /v1/follow/edit     {"policy": a followed policy as it is to be} changes it on the router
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
		Policy  config.Policy     `json:"policy"`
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
			writeJSON(w, d.Status())
		})
	}
	post("", func(ctx context.Context, q question) error { return d.Follow(ctx, q.Router, q.Name) })
	post("/stop", func(_ context.Context, q question) error { return d.StopFollowing(q.Router, q.Remove) })
	post("/tunnels", func(_ context.Context, q question) error { return d.SetFollowTunnels(q.Router, q.Tunnels) })
	post("/edit", func(ctx context.Context, q question) error { return d.EditFollowed(ctx, q.Policy) })
}
