package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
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
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// DeviceSync keeps this device's policies the same as those of the person's
// other devices, through a home device (homesync.Sync). There is one for the
// life of the program, as it goes on while nothing is routed. It does nothing
// until the person pairs this device with a home device.
//
// Its API is for the apps on this device alone: it is beside the Handlers of
// Daemon and Offline, so nobody who manages this computer gets to it. An answer
// is a homesync.View unless something else is said, with the "revision" of this
// device's settings once it syncs: an app sees by it that they changed.
//
//	GET    /v1/sync               how it goes
//	PUT    /v1/sync               {"on":true,"addr":"…"} (either) switches it, and says where the home device is
//	DELETE /v1/sync               ends it here: the policies stay, the keys go
//	POST   /v1/sync/now           syncs, also what could not be used before
//	POST   /v1/sync/anew          puts what is here in the place of what cannot be opened
//	PUT    /v1/sync/tunnels       {"on":true}: this device shares tunnels; {"on":false,"remove":bool}: no more, or no device does
//	POST   /v1/sync/tunnels/save  {"tunnels":["id"],"on":bool}: with their keys for all devices, or no more
//	PUT    /v1/sync/tunnels/share {"exit":"uid","share":"saved|own|all","save":["id"]}
//	POST   /v1/sync/tunnels/use   {"tunnel":"id","missing":"id"}: in the place of one that this device lacks
//	POST   /v1/sync/notes/clear   the person has seen the notes
//	GET    /v1/sync/nearby        home devices that wait for a device -> [{"name","addr"}]
//	POST   /v1/sync/here          {"name":"this device"}: this computer is the home device itself
//	POST   /v1/sync/pair          {"where":"address","name":"this device"} -> {"id","enter"}
//	POST   /v1/sync/pair/{id}/answer      {"entered":[…]} -> the View, or {"error"}
//	*      /v1/sync/key/give      hands the key over: control.PairRoutes
//	POST   /v1/sync/key/take      {"name":"this device"} -> {"id","enter"}
//	POST   /v1/sync/key/take/{id}/answer  {"entered":[…]} -> the View, or {"error"}
//
// A Mac syncs through iCloud. There it is a link between iCloud and the home
// device (homesync.Options.Link): it joins the two documents and leaves the
// settings alone, so there is no "revision", no /v1/sync/anew, and
// /v1/sync/now only asks how the home device's document is. It has besides:
//
//	PUT    /v1/sync/link          {"over":"name"}: the home device names this Mac as the link, in the place of that one ("": of none)
//	POST   /v1/sync/link/join     {"doc":{…},"saved":["…"],"anew":bool}: what is in iCloud, not encrypted,
//	                             and the ids of the tunnels saved there
//	                              -> the View, with "joined" if it went through, and "doc" and "version" for iCloud if that lacks something
//	POST   /v1/sync/link/arrived  {"version":"…"}: iCloud has it
type DeviceSync struct {
	s     *homesync.Sync
	link  bool
	off   *Offline
	mux   *http.ServeMux
	waits snakeypair.Waits // this device hands over its key
	// homes and keys are the pairings in progress, with a home device and with
	// a device that has the key.
	homes, keys joinStore
	joining     sync.Mutex // this computer with itself, or it ends that

	mu sync.Mutex
	d  *Daemon // that routes now, nil: none does
}

// SyncsDevices says whether devices of this system have to do with a home device.
// Those of Apple sync through iCloud, and only a Mac can be a link: an iPhone's
// apps sleep most of the time.
func SyncsDevices() bool { return runtime.GOOS != "ios" }

// NewDeviceSync makes the one for the settings at path. It begins with Start.
func NewDeviceSync(path string, log *Log) *DeviceSync {
	return newDeviceSync(path, log, runtime.GOOS == "darwin")
}

func newDeviceSync(path string, log *Log, link bool) *DeviceSync {
	x := &DeviceSync{link: link, off: &Offline{path: path, asn: asnLists{dir: asnDir(path)}, log: log}, mux: http.NewServeMux()}
	x.s = homesync.New(homesync.Options{
		Path: homesync.Path(path), Read: x.read, Save: x.save, Dial: x.dial, Away: x.dialAway,
		// A phone's battery is worth more than hearing of a change at once.
		Watch: runtime.GOOS != "android",
		Link:  link,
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

// Changed says that the settings of this device were saved. Like NetworkChanged it
// does not wait: the caller may hold the locks of a Daemon, and x may be writing.
func (x *DeviceSync) Changed() {
	if x != nil {
		go x.s.Changed()
	}
}

// NetworkChanged says that this device is on another network, or has one again.
func (x *DeviceSync) NetworkChanged() {
	if x != nil {
		go x.s.NetworkChanged()
	}
}

func (x *DeviceSync) read() (*config.Config, string, error) {
	if d := x.daemon(); d != nil {
		now, rev := d.ConfigAt()
		cfg, err := copyConfig(now)
		return cfg, rev, err
	}
	return x.off.settingsAt()
}

func (x *DeviceSync) save(cfg *config.Config, over string) (rev string, err error) {
	defer caught(x.off.log.Logf, "saving what was synced", &err)
	defer func() {
		if errors.Is(err, errConfigChanged) || errors.Is(err, errStopped) {
			err = homesync.ErrMoved
		}
	}()
	if d := x.daemon(); d != nil {
		return d.SetConfigAt(cfg, over)
	}
	x.mu.Lock()
	defer x.mu.Unlock() // no Daemon starts with what is there now
	if x.d != nil {
		return "", errConfigChanged
	}
	return x.off.SetConfigAt(cfg, over)
}

// Paired says that this device syncs, so its settings may change at any time.
func (x *DeviceSync) Paired() bool { return x != nil && !x.link && x.s.View().Home != "" }

// revision names the settings as they are now ("": this device does not sync, or
// they cannot be read). Apps ask often, so it does not parse them.
func (x *DeviceSync) revision(v homesync.View) string {
	if v.Home == "" || x.link {
		return ""
	}
	if d := x.daemon(); d != nil {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.configRevision()
	}
	settingsMu.Lock()
	defer settingsMu.Unlock()
	rev, _ := fileRevision(x.off.path)
	return rev
}

// syncNowWait is how long an app waits for a round: it goes on after that.
const syncNowWait = 25 * time.Second

// dial connects to the home device at its address, outside the capture.
func (x *DeviceSync) dial(ctx context.Context, home control.Computer) (_ net.Conn, err error) {
	defer caught(x.off.log.Logf, "connecting to the home device", &err)
	if c := x.here(home); c != nil {
		return x.dialHere(ctx, c)
	}
	return x.dialNear(ctx, home.Addr)
}

// dialHere connects to this computer's own home device, set up as c. The port that
// devices use is not for that: on Windows its socket is bound to the network's
// interface.
func (x *DeviceSync) dialHere(ctx context.Context, c *control.Config) (net.Conn, error) {
	d := x.daemon()
	if d == nil {
		return nil, errStopped
	}
	if !c.On {
		return nil, errors.New("syncing through this computer is switched off")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	mine, err := new(net.Dialer).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		return nil, err
	}
	for {
		theirs, err := ln.Accept()
		if err != nil {
			mine.Close()
			return nil, err
		}
		if theirs.RemoteAddr().String() == mine.LocalAddr().String() {
			go d.sync.Take(theirs)
			return mine, nil
		}
		theirs.Close() // another program's
	}
}

// leaveHere takes this computer off the list of its own home device, where it had
// the key of home. While routing is stopped it stays there, for the person to
// remove: nobody has the key any more.
func (x *DeviceSync) leaveHere(home control.Computer) {
	d := x.daemon()
	pin, err := (&control.Config{Cert: home.Cert, Key: home.Key}).Pin()
	if d == nil || err != nil {
		return
	}
	for _, c := range d.sync.Config().Controllers {
		if auth.PinsEqual(c.Pin, pin) {
			if err := d.sync.Remove(c.Name); err != nil {
				x.off.log.Logf("sync home: could not remove %s: %v", c.Name, err)
			}
			return
		}
	}
}

// here is what this computer has set up as a home device, if home is this
// computer itself; else nil.
func (x *DeviceSync) here(home control.Computer) *control.Config {
	var c *control.Config
	if d := x.daemon(); d != nil {
		c = d.sync.Config()
	} else {
		_, settings := synchome.Paths(x.off.path)
		c, _ = control.Load(settings)
	}
	if c == nil || c.Cert == "" {
		return nil
	}
	if pin, err := c.Pin(); err != nil || !auth.PinsEqual(pin, home.Pin) {
		return nil
	}
	return c
}

// joinHere has this computer sync through itself: its own home device lets it in
// without icons, as both are here.
func (x *DeviceSync) joinHere(name string) error {
	if name != "" && !snakeypair.GoodName(strings.TrimSpace(name)) {
		return snakeypair.ErrBadName
	}
	d := x.daemon()
	if d == nil {
		return errStopped
	}
	if name = strings.TrimSpace(name); name == "" {
		name = computerName()
	}
	if !d.sync.Config().On {
		return errors.New("let devices sync through this computer first")
	}
	var own control.Config
	if err := own.Fill(name); err != nil {
		return err
	}
	pin, err := own.Pin()
	if err != nil {
		return err
	}
	_, ticket, undo, err := d.sync.Add(pair.Device{Name: name, Pin: pin}, "")
	if err != nil {
		return err
	}
	t, err := control.ParseTicket(ticket)
	if err == nil {
		err = x.s.Connect(control.NewComputer(t, "127.0.0.1", own.Cert, own.Key))
	}
	if err != nil {
		undo()
	}
	return err
}

func (x *DeviceSync) dialNear(ctx context.Context, addr string) (net.Conn, error) {
	if d := x.daemon(); d != nil {
		return d.localDial(ctx, addr)
	}
	return new(net.Dialer).DialContext(ctx, "tcp", addr)
}

var errNoWay = errors.New("no tunnel of this device leads to the home device")

// dialAway connects by a tunnel of this device that ends at the home device.
func (x *DeviceSync) dialAway(ctx context.Context, home control.Computer, t synchome.Tunnels) (_ net.Conn, err error) {
	defer caught(x.off.log.Logf, "connecting to the home device", &err)
	d := x.daemon()
	if d == nil {
		return nil, errNoWay
	}
	tun := d.tunnelTo(t)
	if tun == nil {
		return nil, errNoWay
	}
	err = errNoWay
	for _, addr := range homeAddrs(home.Addr, tun) {
		try, stop := context.WithTimeout(ctx, computerDialWait)
		var c net.Conn
		c, err = tun.DialContext(try, "tcp", addr.String())
		stop()
		if err == nil {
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

// deviceView is homesync.View with what only the program knows.
type deviceView struct {
	homesync.View
	Revision string `json:"revision,omitempty"`
	// Here: the home device is this computer itself.
	Here bool `json:"here,omitempty"`
}

func (x *DeviceSync) view() deviceView {
	v := x.s.View()
	home, had := x.s.Home()
	return deviceView{v, x.revision(v), had && x.here(home) != nil}
}

const (
	// dropLinkWait is how long the end of the sync waits for the home device.
	dropLinkWait = 5 * time.Second
	// mostJoined is how long iCloud's document may be: that has 1 MB for it,
	// compressed.
	mostJoined = 64 << 20
)

func (x *DeviceSync) linkRoutes(view func(http.ResponseWriter, error)) {
	x.mux.HandleFunc("PUT /v1/sync/link", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Over string }
		if !readJSON(w, r, &q) {
			return
		}
		ctx, stop := context.WithTimeout(r.Context(), syncNowWait)
		defer stop()
		// That another one is it matters only where there can be just one, and is
		// in the View then.
		if err := x.s.TakeLink(ctx, q.Over); err != nil && !errors.Is(err, synchome.ErrLinked) {
			view(w, err)
			return
		}
		view(w, nil)
	})
	x.mux.HandleFunc("POST /v1/sync/link/join", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Doc   json.RawMessage
			Saved []string
			Anew  bool
		}
		if !readUpTo(w, r, mostJoined, &q) {
			return
		}
		ctx, stop := context.WithTimeout(r.Context(), syncNowWait)
		defer stop()
		j, err := x.s.Join(ctx, q.Doc, q.Saved, q.Anew)
		if errors.Is(err, homesync.ErrNoHome) {
			view(w, err)
			return
		}
		// What else went wrong is in the View.
		out := struct {
			deviceView
			Joined  bool            `json:"joined"`
			Doc     json.RawMessage `json:"doc,omitempty"`
			Version string          `json:"version,omitempty"`
		}{deviceView: x.view(), Joined: err == nil}
		if err == nil {
			out.Doc, out.Version = j.Doc, j.Version
		}
		writeJSON(w, out)
	})
	x.mux.HandleFunc("POST /v1/sync/link/arrived", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Version string }
		if readJSON(w, r, &q) {
			view(w, x.s.Arrived(q.Version))
		}
	})
}

// choiceRoutes are the calls for what is up to this device.
func (x *DeviceSync) choiceRoutes(view func(http.ResponseWriter, error)) {
	x.mux.HandleFunc("PUT /v1/sync/switches", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Own    bool
			Agreed []policysync.SwitchChange
		}
		// Each policy can be there once for each profile.
		if !readUpTo(w, r, 4<<20, &q) {
			return
		}
		if q.Own {
			view(w, x.s.KeepSwitches())
			return
		}
		ctx, stop := context.WithTimeout(r.Context(), syncNowWait)
		defer stop()
		left, err := x.s.ShareSwitches(ctx, q.Agreed)
		if err != nil {
			view(w, err)
			return
		}
		writeJSON(w, struct {
			deviceView
			Changes []policysync.SwitchChange `json:"changes,omitempty"`
		}{x.view(), left})
	})
	x.mux.HandleFunc("PUT /v1/sync/dns", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Own   bool
			Which string
		}
		if !readJSON(w, r, &q) {
			return
		}
		if q.Own {
			view(w, x.s.KeepDNS())
			return
		}
		ctx, stop := context.WithTimeout(r.Context(), syncNowWait)
		defer stop()
		asks, err := x.s.ShareDNS(ctx, q.Which)
		if err != nil {
			view(w, err)
			return
		}
		writeJSON(w, struct {
			deviceView
			Differs bool `json:"differs,omitempty"`
		}{x.view(), asks})
	})
	x.mux.HandleFunc("PUT /v1/sync/tunnels", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ On, Remove bool }
		if readJSON(w, r, &q) {
			view(w, x.s.ShareTunnels(q.On, q.Remove))
		}
	})
	x.mux.HandleFunc("POST /v1/sync/tunnels/save", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Tunnels []string
			On      bool
		}
		if readJSON(w, r, &q) {
			view(w, x.s.SaveTunnels(q.Tunnels, q.On))
		}
	})
	x.mux.HandleFunc("PUT /v1/sync/tunnels/share", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Exit  string
			Share policysync.Share
			Save  []string
		}
		if readJSON(w, r, &q) {
			view(w, x.s.SetShare(q.Exit, q.Share, q.Save))
		}
	})
	x.mux.HandleFunc("POST /v1/sync/tunnels/use", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Tunnel, Missing string }
		if readJSON(w, r, &q) {
			view(w, x.s.UseFor(q.Tunnel, q.Missing))
		}
	})
	x.mux.HandleFunc("GET /v1/sync/items", func(w http.ResponseWriter, r *http.Request) {
		out, err := x.s.Here()
		if err != nil {
			view(w, err)
			return
		}
		writeJSON(w, out)
	})
	x.mux.HandleFunc("PUT /v1/sync/items", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			policysync.Ref
			Here   bool
			Answer string
		}
		if !readJSON(w, r, &q) {
			return
		}
		ask, err := x.s.Keep(q.Ref, q.Here, q.Answer)
		if err != nil {
			view(w, err)
			return
		}
		writeJSON(w, struct {
			deviceView
			Ask *policysync.Ask `json:"ask,omitempty"`
		}{x.view(), ask})
	})
}

func (x *DeviceSync) routes() {
	view := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, homesync.ErrNoHome), errors.Is(err, homesync.ErrHasHome):
			fail(w, http.StatusConflict, err.Error())
		case err != nil:
			fail(w, http.StatusBadRequest, err.Error())
		default:
			writeJSON(w, x.view())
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
		x.joining.Lock()
		defer x.joining.Unlock()
		home, had := x.s.Home()
		if x.link && had {
			ctx, stop := context.WithTimeout(r.Context(), dropLinkWait)
			x.s.DropLink(ctx)
			stop()
		}
		err := x.s.Disconnect()
		if err == nil && had && x.here(home) != nil {
			x.leaveHere(home)
		}
		view(w, err)
	})
	// What goes wrong in a round is in the View.
	round := func(do func(context.Context) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if v := x.s.View(); v.Home == "" && v.FileError == "" {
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
	if x.link {
		x.linkRoutes(view)
	} else {
		x.choiceRoutes(view)
		x.mux.HandleFunc("POST /v1/sync/anew", round(x.s.Anew))
	}
	x.mux.HandleFunc("POST /v1/sync/notes/clear", func(w http.ResponseWriter, r *http.Request) { view(w, x.s.ClearNotes()) })

	x.mux.HandleFunc("GET /v1/sync/nearby", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, snakeypair.FindSyncHomes(r.Context(), 2*time.Second))
	})
	// mayPair answers when this device cannot pair with a home device.
	mayPair := func(w http.ResponseWriter) bool {
		v := x.s.View()
		if v.FileError != "" {
			fail(w, http.StatusConflict, v.FileError)
			return false
		}
		// One that does not let this device in any more may do so again.
		if v.Home != "" && v.Needs != homesync.NeedsPairing {
			view(w, homesync.ErrHasHome)
			return false
		}
		return true
	}
	x.mux.HandleFunc("POST /v1/sync/here", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Name string }
		if !readJSON(w, r, &q) {
			return
		}
		x.joining.Lock()
		defer x.joining.Unlock()
		if mayPair(w) {
			view(w, x.joinHere(q.Name))
		}
	})
	x.mux.HandleFunc("POST /v1/sync/pair", func(w http.ResponseWriter, r *http.Request) {
		if !mayPair(w) {
			return
		}
		joinPairing(w, r, &x.homes, func(ctx context.Context, where string, o snakeypair.JoinOptions) (*snakeypair.Joining, error) {
			o.Dial = x.dialNear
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
