package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/homesync"
	"github.com/irisariuan/snake-core/shared/policysync"
	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake-core/shared/synchome"
	"github.com/irisariuan/snake-core/shared/wgconf"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// DeviceSync keeps this device's policies the same as those of the person's
// other devices, through a home device (homesync.Sync). There is one for the
// life of the program, as it goes on while nothing is routed. It does nothing
// until the person pairs this device with a home device.
//
// Its API is for the apps on this device alone: it is beside the Handlers of
// Daemon and Offline, so nobody who manages this computer gets to it. An answer
// is a homesync.View unless something else is said.
//
//	GET    /v1/sync               how it goes
//	PUT    /v1/sync               {"on":true,"addr":"…"} (either) switches it, and says where the home device is
//	DELETE /v1/sync               ends it here: the policies stay, the keys go
//	POST   /v1/sync/now           syncs, also what could not be used before
//	POST   /v1/sync/anew          puts what is here in the place of what cannot be opened
//	POST   /v1/sync/notes/clear   the person has seen the notes
//	GET    /v1/sync/nearby        home devices that wait for a device -> [{"name","addr"}]
//	POST   /v1/sync/pair          {"where":"address","name":"this device"} -> {"id","enter"}
//	POST   /v1/sync/pair/{id}/answer      {"entered":[…]} -> the View, or {"error"}
//	*      /v1/sync/key/give      hands the key over: control.PairRoutes
//	POST   /v1/sync/key/take      {"name":"this device"} -> {"id","enter"}
//	POST   /v1/sync/key/take/{id}/answer  {"entered":[…]} -> the View, or {"error"}
type DeviceSync struct {
	s     *homesync.Sync
	off   *Offline
	mux   *http.ServeMux
	waits snakeypair.Waits // this device hands over its key
	// homes and keys are the pairings in progress, with a home device and with
	// a device that has the key.
	homes, keys joinStore

	mu sync.Mutex
	d  *Daemon // that routes now, nil: none does
}

// SyncsDevices says whether devices of this system sync through a home device.
// Those of Apple sync through iCloud.
func SyncsDevices() bool { return runtime.GOOS != "darwin" && runtime.GOOS != "ios" }

// NewDeviceSync makes the one for the settings at path. It begins with Start.
func NewDeviceSync(path string, log *Log) *DeviceSync {
	x := &DeviceSync{off: &Offline{path: path, asn: asnLists{dir: asnDir(path)}, log: log}, mux: http.NewServeMux()}
	x.s = homesync.New(homesync.Options{
		Path: homesync.Path(path), Read: x.read, Save: x.save, Dial: x.dial,
		// A phone's battery is worth more than hearing of a change at once.
		Watch: runtime.GOOS != "android",
		Logf:  log.Logf, Caught: caught,
	})
	x.routes()
	return x
}

// Start syncs from now on, until Close.
func (x *DeviceSync) Start() { x.s.Start() }

// Close ends it for good.
func (x *DeviceSync) Close() {
	if x != nil {
		x.waits.Close(ErrClosed)
		x.s.Close()
	}
}

// Over is h with the API of x, which may be nil.
func (x *DeviceSync) Over(h http.Handler) http.Handler {
	if x == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/v1/sync"); ok && (rest == "" || rest[0] == '/') && rest != "/home" && !strings.HasPrefix(rest, "/home/") {
			x.mux.ServeHTTP(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// Starting runs start, which reads the settings and makes the Daemon that has
// them from then on: x writes none meanwhile.
func (x *DeviceSync) Starting(start func() (*Daemon, error)) (*Daemon, error) {
	if x == nil {
		return start()
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	d, err := start()
	if err == nil {
		x.d = d
		d.devices.Store(x)
		x.s.NetworkChanged() // there may be a tunnel to the home device
	}
	return d, err
}

// Ended says that d has closed.
func (x *DeviceSync) Ended(d *Daemon) {
	if x == nil {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.d == d {
		x.d = nil
		x.s.NetworkChanged()
	}
}

func (x *DeviceSync) daemon() *Daemon {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.d
}

// Changed says that the settings of this device were saved.
func (x *DeviceSync) Changed() {
	if x != nil {
		x.s.Changed()
	}
}

// NetworkChanged says that this device is on another network, or has one again.
func (x *DeviceSync) NetworkChanged() {
	if x != nil {
		x.s.NetworkChanged()
	}
}

func (x *DeviceSync) read() (*config.Config, string, error) {
	if d := x.daemon(); d != nil {
		now, rev := d.ConfigAt()
		cfg, err := copyConfig(now)
		return cfg, rev, err
	}
	settingsMu.Lock()
	defer settingsMu.Unlock()
	return x.saved()
}

// saved is the file's settings, named by what is in it. settingsMu is held.
func (x *DeviceSync) saved() (_ *config.Config, _ string, err error) {
	defer caught(x.off.log.Logf, "reading the settings", &err)
	b, err := os.ReadFile(x.off.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, "", err
	}
	cfg, err := config.Load(x.off.path)
	if err != nil {
		// What is wrong may name what is in them.
		return nil, "", errors.New("the settings of this device cannot be read")
	}
	sum := sha256.Sum256(b)
	return cfg, hex.EncodeToString(sum[:]), nil
}

func (x *DeviceSync) save(cfg *config.Config, over string) (string, error) {
	x.mu.Lock()
	if d := x.d; d != nil {
		x.mu.Unlock() // it takes long: tunnels open
		rev, err := d.SetConfigAt(cfg, over)
		if errors.Is(err, errConfigChanged) || errors.Is(err, errStopped) {
			err = homesync.ErrMoved
		}
		return rev, err
	}
	defer x.mu.Unlock() // no Daemon starts with what is there now
	settingsMu.Lock()
	defer settingsMu.Unlock()
	_, now, err := x.saved()
	if err != nil {
		return "", err
	}
	if now != over {
		return "", homesync.ErrMoved
	}
	s, err := readFollowStore(x.off.path)
	if err != nil {
		return "", err
	}
	if err := x.off.saveLocked(cfg, s, s.Routers); err != nil {
		return "", err
	}
	_, now, err = x.saved()
	return now, err
}

// syncNowWait is how long an app waits for a round: it goes on after that.
const syncNowWait = 25 * time.Second

// homeDialWait is how long the home device has to answer at its address before
// the tunnel to it is tried.
const homeDialWait = 3 * time.Second

// dial connects to the home device: at its address, else by a tunnel of this
// device that ends at it.
func (x *DeviceSync) dial(ctx context.Context, home control.Computer, t synchome.Tunnels) (_ net.Conn, err error) {
	defer caught(x.off.log.Logf, "connecting to the home device", &err)
	d := x.daemon()
	if d == nil {
		return new(net.Dialer).DialContext(ctx, "tcp", home.Addr)
	}
	tun := d.tunnelTo(t)
	if tun == nil {
		return d.localDial(ctx, home.Addr)
	}
	near, stop := context.WithTimeout(ctx, homeDialWait)
	c, err := d.localDial(near, home.Addr)
	stop()
	if err == nil {
		return c, nil
	}
	for _, addr := range homeAddrs(home.Addr, tun) {
		try, stop := context.WithTimeout(ctx, computerDialWait)
		c, e := tun.DialContext(try, "tcp", addr.String())
		stop()
		if e == nil {
			return c, nil
		}
	}
	return nil, err
}

// homeAddrs is where the home device with the address addr is in the tunnel tun
// to its server: at the same address, or at the server's own one, where the
// tunnel has its lookups answered.
func homeAddrs(addr string, tun running) (out []netip.AddrPort) {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return nil
	}
	if at, err := netip.ParseAddrPort(addr); err == nil {
		out = append(out, netip.AddrPortFrom(at.Addr().Unmap(), at.Port()))
	}
	for _, a := range tun.DNS() {
		if at := netip.AddrPortFrom(a.Unmap(), uint16(port)); at.Addr().IsPrivate() && !slices.Contains(out, at) {
			out = append(out, at)
		}
	}
	return slices.DeleteFunc(out, func(a netip.AddrPort) bool { return !tun.Has(a.Addr()) })
}

// tunnelTo is a tunnel in use to a computer with these servers, nil if there is
// none.
func (d *Daemon) tunnelTo(to synchome.Tunnels) running {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, t := range d.cfg.Tunnels {
		tun := d.tunnels[t.ID]
		if tun == nil {
			continue
		}
		switch t.Type {
		case config.TypeSnakey:
			conf := t.Conf
			if inv, ok := d.invites[t.ID]; ok && inv.from == conf {
				conf = inv.to
			}
			if c, err := snakeyconf.Parse(conf); err == nil && to.ServerPin != "" && c.ServerPin == to.ServerPin {
				return tun
			}
		case config.TypeWireGuard:
			c, err := wgconf.Parse(t.Conf)
			if err == nil && to.WireGuardKey != "" && slices.ContainsFunc(c.Peers, func(p wgconf.Peer) bool { return p.PublicKey == to.WireGuardKey }) {
				return tun
			}
		}
	}
	return nil
}

// Tests put a stand-in here.
var findSyncHomes = snakeypair.FindSyncHomes

func (x *DeviceSync) routes() {
	view := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, homesync.ErrNoHome), errors.Is(err, homesync.ErrHasHome):
			fail(w, http.StatusConflict, err.Error())
		case err != nil:
			fail(w, http.StatusBadRequest, err.Error())
		default:
			writeJSON(w, x.s.View())
		}
	}
	x.mux.HandleFunc("GET /v1/sync", func(w http.ResponseWriter, r *http.Request) { view(w, nil) })
	x.mux.HandleFunc("PUT /v1/sync", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			On   *bool
			Addr string
		}
		if !readJSON(w, r, &q) {
			return
		}
		var err error
		if q.Addr != "" {
			err = x.s.SetAddr(q.Addr)
		}
		if err == nil && q.On != nil {
			if !*q.On {
				x.waits.Stop(pair.SyncKey)
			}
			err = x.s.Set(*q.On)
		}
		view(w, err)
	})
	x.mux.HandleFunc("DELETE /v1/sync", func(w http.ResponseWriter, r *http.Request) {
		x.waits.Stop(pair.SyncKey)
		view(w, x.s.Disconnect())
	})
	// What goes wrong in a round is in the View.
	round := func(do func(context.Context) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if x.s.View().Home == "" {
				view(w, homesync.ErrNoHome)
				return
			}
			ctx, stop := context.WithTimeout(r.Context(), syncNowWait)
			defer stop()
			do(ctx)
			view(w, nil)
		}
	}
	x.mux.HandleFunc("POST /v1/sync/now", round(x.s.Now))
	x.mux.HandleFunc("POST /v1/sync/anew", round(x.s.Anew))
	x.mux.HandleFunc("POST /v1/sync/notes/clear", func(w http.ResponseWriter, r *http.Request) { view(w, x.s.ClearNotes()) })

	x.mux.HandleFunc("GET /v1/sync/nearby", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, findSyncHomes(r.Context(), 2*time.Second))
	})
	x.mux.HandleFunc("POST /v1/sync/pair", func(w http.ResponseWriter, r *http.Request) {
		// One that does not let this device in any more may do so again.
		if v := x.s.View(); v.Home != "" && v.Needs != homesync.NeedsPairing {
			view(w, homesync.ErrHasHome)
			return
		}
		joinPairing(w, r, &x.homes, func(ctx context.Context, where string, o snakeypair.JoinOptions) (*snakeypair.Joining, error) {
			o.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
				if d := x.daemon(); d != nil {
					return d.localDial(ctx, addr)
				}
				return new(net.Dialer).DialContext(ctx, "tcp", addr)
			}
			return snakeypair.JoinSync(ctx, where, o)
		})
	})
	answer := func(from *joinStore, use func(snakeypair.PairedControl) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var q snakeypair.Verdict
			if !readJSON(w, r, &q) {
				return
			}
			j := from.take(r.PathValue("id"))
			if j == nil {
				fail(w, http.StatusNotFound, "this pairing is over: start again")
				return
			}
			p, err := j.AnswerControl(q)
			if err == nil {
				err = use(p)
			}
			if err != nil {
				// Wrong icons, or a no on either side, is an outcome, not a failed call.
				writeJSON(w, map[string]string{"error": err.Error()})
				return
			}
			view(w, nil)
		}
	}
	x.mux.HandleFunc("POST /v1/sync/pair/{id}/answer", answer(&x.homes, func(p snakeypair.PairedControl) error {
		c, err := computerOf(p)
		if err != nil {
			return err
		}
		return x.s.Connect(c)
	}))

	control.PairRoutes(x.mux, "/v1/sync/key/give", keyGiver{x})
	x.mux.HandleFunc("POST /v1/sync/key/take", func(w http.ResponseWriter, r *http.Request) {
		joinPairing(w, r, &x.keys, func(ctx context.Context, _ string, o snakeypair.JoinOptions) (*snakeypair.Joining, error) {
			c, err := x.s.Client()
			if err != nil {
				return nil, err
			}
			return c.TakeKey(ctx, o.Name)
		})
	})
	x.mux.HandleFunc("POST /v1/sync/key/take/{id}/answer", answer(&x.keys, func(p snakeypair.PairedControl) error {
		var k policysync.Key
		if json.Unmarshal([]byte(p.Ticket), &k) != nil {
			return errors.New("the other device sent something that is not a key")
		}
		return x.s.TakeKey(k)
	}))
}

// keyGiver hands this device's key over to another one, whose person enters the
// icons that the status has.
type keyGiver struct{ x *DeviceSync }

func (g keyGiver) PairWait(string, bool) (st snakeypair.Status, _ error) {
	key, err := g.x.s.Key()
	if err != nil {
		return st, err
	}
	text, err := json.Marshal(key)
	if err != nil {
		return st, err
	}
	c, err := g.x.s.Client()
	if err != nil {
		return st, err
	}
	return c.GiveKey(context.Background(), &g.x.waits, string(text))
}

func (g keyGiver) PairStatus(id string) (snakeypair.Status, error) {
	return g.x.waits.Status(pair.SyncKey, id)
}

func (g keyGiver) PairAnswer(id string, match bool) (snakeypair.Status, error) {
	return g.x.waits.Answer(pair.SyncKey, id, match)
}

func (g keyGiver) PairCancel(id string) (snakeypair.Status, error) {
	return g.x.waits.Cancel(pair.SyncKey, id)
}
