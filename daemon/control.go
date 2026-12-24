package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Managing this computer from other devices on the local network
// (package control). Its settings are a file of their own
// (control.Path), not in the configuration, which controllers change.
//
// API, for the apps of this computer only:
//
//	GET    /v1/control   -> {"on","port","controllers":[{"name","pin","added"}],"status"}
//	PUT    /v1/control   {"on":true,"port":7446} -> the same; controllers are not changed
//	POST   /v1/control/pair  {"name":"optional","colors":true} wait for a device by icons -> pairing
//	GET    /v1/control/pair  the pairing in progress or last
//	POST   /v1/control/pair/{id}/answer  {"match":true} an older device's icons -> pairing
//	POST   /v1/control/pair/{id}/cancel  -> pairing
//	DELETE /v1/control/controllers/{name} -> as GET /v1/control
//
// For both the apps here and controllers:
//
//	GET  /v1/policies       -> [{"id","name","on","folder_off","text"}]
//	POST /v1/policies/{id}  {"on":true} -> the same
//
// controlled lists what a controller may call.

// ControlView is what GET /v1/control answers.
type ControlView struct {
	On          bool                 `json:"on"`
	Port        int                  `json:"port"`
	Controllers []control.Controller `json:"controllers"`
	Status      control.Status       `json:"status"`
	// FileError: the file could not be read. Changes are refused until
	// it is fixed or removed, so the controllers are not forgotten.
	FileError string `json:"file_error,omitempty"`
}

// PolicySwitch is a policy's on/off, as it counts now: the running
// profile's, or its own while none runs.
type PolicySwitch struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	On   bool   `json:"on"`
	// FolderOff: a folder it is in is off, so it does nothing.
	FolderOff bool `json:"folder_off,omitempty"`
	// Text says how its connections go now.
	Text string `json:"text"`
}

// controlAPI is a source of the API that others may manage (a running
// Daemon).
type controlAPI interface {
	Control() ControlView
	SetControl(on bool, port int) error
	ControlPairWait(name string, enter bool) (snakeypair.Status, error)
	ControlPairStatus(id string) (snakeypair.Status, error)
	ControlPairAnswer(id string, match bool) (snakeypair.Status, error)
	ControlPairCancel(id string) (snakeypair.Status, error)
	RemoveController(name string) error
	Policies() []PolicySwitch
	SetPolicy(id int, on bool) error
}

var (
	errNoController = errors.New("no such device manages this computer")
	errNoPolicy     = errors.New("no such policy")
)

type controllerKey struct{}

// fromController: the request is a controller's, not an app's here.
func fromController(r *http.Request) bool { return r.Context().Value(controllerKey{}) != nil }

// controlled answers controllers. They may do what the apps here do, the
// tunnels' keys and the activity included (the person's choice), but
// not say who else may manage this computer, manage others through it,
// or start and stop the helper: that would shut them out. Nor may they
// change HTTPS interception (setsMITM), which gives away what is inside
// the connections. They may change the code of extensions, but not allow it to
// run: changed code waits for the person at the computer (extensions.go).
func controlled(h http.Handler) http.Handler {
	mux := http.NewServeMux()
	marked := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), controllerKey{}, true)))
	})
	for _, p := range []string{
		"GET /v1/status",
		"GET /v1/config",
		"PUT /v1/config",
		"GET /v1/records",
		"POST /v1/test",
		"POST /v1/lookup",
		"GET /v1/path",
		"GET /v1/logs",
		"GET /v1/mitm",
		"GET /v1/mitm/ca",
		"POST /v1/rules/check",
		"POST /v1/lists/read",
		"POST /v1/lists/text",
		"POST /v1/home/check",
		"GET /v1/home/copies",
		"POST /v1/home/copies",
		"POST /v1/home/copies/icons",
		"GET /v1/follow",
		"POST /v1/follow",
		"POST /v1/follow/stop",
		"POST /v1/follow/tunnels",
		"POST /v1/follow/edit",
		"POST /v1/follow/own",
		"POST /v1/follow/back",
		"POST /v1/snakey/import",
		"GET /v1/snakey/pair/nearby",
		"POST /v1/snakey/pair/join",
		"POST /v1/snakey/pair/join/{id}/answer",
		"GET /v1/policies",
		"POST /v1/policies/{id}",
		"POST /v1/pause",
		"POST /v1/resume",
		"POST /v1/tunnels/{id}/restart",
		"POST /v1/tunnels/{id}/check",
		"GET /v1/server",
		"PUT /v1/server",
		"GET /v1/server/pair",
		"POST /v1/server/pair",
		"POST /v1/server/pair/{id}/answer",
		"POST /v1/server/pair/{id}/cancel",
		"POST /v1/server/openvpn/clients",
		"DELETE /v1/server/openvpn/clients/{name}",
		"POST /v1/server/wireguard/clients",
		"DELETE /v1/server/wireguard/clients/{name}",
	} {
		mux.Handle(p, marked)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fail(w, http.StatusForbidden, "this can only be done on the computer itself")
	})
	return mux
}

// newControl makes the server for controllers (off).
func (d *Daemon) newControl() {
	o := control.Options{Handler: controlled(d.Handler()), Allow: d.controlAllowed, Logf: d.logf}
	if lc, ok := d.sys.(platform.ListenControl); ok {
		o.Control = lc.ListenControl
	}
	d.ctl = control.New(o)
	d.ctlConf = &control.Config{}
}

// startControl loads the file and listens if it is on. A problem is
// logged and in the view; routing goes on.
func (d *Daemon) startControl() {
	d.ctlMu.Lock()
	defer d.ctlMu.Unlock()
	path := control.Path(d.path)
	c, err := control.Load(path)
	if err != nil {
		d.logf("control: %v", err)
		d.mu.Lock()
		d.ctlLoadErr = err.Error()
		d.mu.Unlock()
		return
	}
	if c.On && (c.Cert == "" || c.Key == "") { // switched on by hand
		if err := c.Fill(computerName()); err != nil {
			d.logf("control: %v", err)
			return
		}
		if err := c.Save(path); err != nil {
			d.logf("control: %v", err)
		}
	}
	d.mu.Lock()
	d.ctlConf = c
	d.mu.Unlock()
	d.ctl.Apply(c) // logs trouble, tries again and has it in its status
}

// Control returns the settings, without the key, and the state.
func (d *Daemon) Control() ControlView {
	d.mu.Lock()
	c, bad := d.ctlConf, d.ctlLoadErr
	d.mu.Unlock()
	v := ControlView{Controllers: []control.Controller{}, FileError: bad}
	if c != nil {
		v.On, v.Port = c.On, c.TCPPort()
		v.Controllers = append(v.Controllers, c.Controllers...)
	}
	if d.ctl != nil {
		v.Status = d.ctl.Status()
	}
	return v
}

// SetControl switches it on or off; port 0 is the default one.
func (d *Daemon) SetControl(on bool, port int) error {
	if port == pair.Port {
		return fmt.Errorf("port %d is where devices pair: choose another", port)
	}
	err := func() error {
		d.ctlMu.Lock()
		defer d.ctlMu.Unlock()
		return d.changeControl(func(c *control.Config) error {
			if port == control.DefaultPort {
				port = 0
			}
			c.On, c.Port = on, port
			return nil
		})
	}()
	if !on && err == nil {
		d.stopPairing(pair.Control) // waits for addController, which takes ctlMu
	}
	return err
}

// RemoveController lets a device manage this computer no more.
func (d *Daemon) RemoveController(name string) error {
	d.ctlMu.Lock()
	defer d.ctlMu.Unlock()
	return d.changeControl(func(c *control.Config) error {
		n := len(c.Controllers)
		c.Controllers = slices.DeleteFunc(c.Controllers, func(x control.Controller) bool { return strings.EqualFold(x.Name, name) })
		if len(c.Controllers) == n {
			return errNoController
		}
		return nil
	})
}

// changeControl changes a copy of the settings, saves it and applies it.
// That it cannot listen now is no error: the status says so, and it
// tries again. d.ctlMu is held.
func (d *Daemon) changeControl(change func(*control.Config) error) error {
	d.mu.Lock()
	cur, bad := d.ctlConf, d.ctlLoadErr
	d.mu.Unlock()
	if bad != "" {
		return errors.New("the file with the devices that may manage this computer could not be read (" + bad + "): fix or remove it and restart the helper")
	}
	if d.ctl == nil {
		return errors.New("the helper is not routing")
	}
	c := cur.Clone()
	if err := change(c); err != nil {
		return err
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if c.On {
		if err := c.Fill(computerName()); err != nil {
			return err
		}
	}
	if err := c.Save(control.Path(d.path)); err != nil {
		return err
	}
	d.mu.Lock()
	d.ctlConf = c
	d.mu.Unlock()
	d.ctl.Apply(c)
	// The firewall's rules follow.
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	d.mu.Lock()
	srv := d.srvConf
	d.mu.Unlock()
	d.serving(srv)
	return nil
}

// ControlPairWait starts waiting for a device that may manage this
// computer; name, if set, is the name to list it under.
func (d *Daemon) ControlPairWait(name string, enter bool) (snakeypair.Status, error) {
	name = strings.TrimSpace(name)
	if name != "" && !goodName(name) {
		return snakeypair.Status{}, errBadName
	}
	on := func() error {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.ctlConf == nil || !d.ctlConf.On {
			return errors.New("let devices manage this computer first")
		}
		return nil
	}
	return d.startWait(pair.Control, enter, d.pairServer(), d.controlAllowed, on, func(dev pair.Device, _ string) (string, string, func(), error) {
		return d.addController(dev, name)
	})
}

// ControlPairStatus, ControlPairAnswer and ControlPairCancel are
// PairStatus and so on for ControlPairWait's pairing.
func (d *Daemon) ControlPairStatus(id string) (snakeypair.Status, error) {
	return pairStatus(d.waitOf(pair.Control, id))
}

func (d *Daemon) ControlPairAnswer(id string, match bool) (snakeypair.Status, error) {
	return pairAnswer(d.waitOf(pair.Control, id), match)
}

func (d *Daemon) ControlPairCancel(id string) (snakeypair.Status, error) {
	return pairCancel(d.waitOf(pair.Control, id))
}

// addController lets a paired device manage this computer. It returns
// the name it is listed under, what the device needs to connect
// (control.Ticket) and how to remove it again.
func (d *Daemon) addController(dev pair.Device, name string) (string, string, func(), error) {
	d.ctlMu.Lock()
	defer d.ctlMu.Unlock()
	var tk control.Ticket
	var before []control.Controller // the same key's earlier entry
	same := func(x control.Controller) bool { return auth.PinsEqual(x.Pin, dev.Pin) }
	err := d.changeControl(func(c *control.Config) error {
		if !c.On {
			return errors.New("managing this computer was switched off")
		}
		if !auth.ValidPin(dev.Pin) {
			return errors.New("the device sent no valid key")
		}
		// The same key again is the same device.
		if i := slices.IndexFunc(c.Controllers, same); i >= 0 {
			before = []control.Controller{c.Controllers[i]}
			c.Controllers = slices.Delete(c.Controllers, i, i+1)
		}
		want := name
		if want == "" {
			want = strings.TrimSpace(dev.Name)
		}
		if want == "" || !goodName(want) {
			want = "device"
		}
		taken := func(n string) bool {
			return slices.ContainsFunc(c.Controllers, func(x control.Controller) bool { return strings.EqualFold(x.Name, n) })
		}
		name = want
		for i := 2; taken(name); i++ {
			name = fmt.Sprintf("%s-%d", want, i)
		}
		c.Controllers = append(c.Controllers, control.Controller{Name: name, Pin: dev.Pin, Added: time.Now().UTC().Truncate(time.Second)})
		pin, err := c.Pin()
		if err != nil {
			return err
		}
		tk = control.Ticket{Name: computerName(), Pin: pin, Port: c.TCPPort()}
		return nil
	})
	if err != nil {
		return "", "", nil, err
	}
	undo := func() {
		d.ctlMu.Lock()
		defer d.ctlMu.Unlock()
		err := d.changeControl(func(c *control.Config) error {
			n := len(c.Controllers)
			c.Controllers = slices.DeleteFunc(c.Controllers, same)
			if len(c.Controllers) == n {
				return errNoController // removed by the person meanwhile
			}
			// What it had before stays, unless its name went to another.
			for _, b := range before {
				if !slices.ContainsFunc(c.Controllers, func(x control.Controller) bool { return strings.EqualFold(x.Name, b.Name) }) {
					c.Controllers = append(c.Controllers, b)
				}
			}
			return nil
		})
		if err != nil && !errors.Is(err, errNoController) {
			d.logf("control: could not remove %s again: %v", name, err)
		}
	}
	return name, tk.String(), undo, nil
}

// controlAllowed: controllers pair and connect from this computer's
// networks only (localOnly).
func (d *Daemon) controlAllowed(a netip.Addr) bool { return localOnly(d.pairServer())(a) }

// pairServer is the server's configuration, an empty one if none is set
// up: its networks and host matter to who may pair and where.
func (d *Daemon) pairServer() *config.Server {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.srvConf == nil {
		return &config.Server{}
	}
	return d.srvConf
}

// computerName is this computer's name without its domain.
func computerName() string {
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	if host == "" {
		return "computer"
	}
	return host
}

// Policies lists the policies' switches.
func (d *Daemon) Policies() []PolicySwitch {
	st := d.Status()
	cfg := d.Config()
	// The profile as SetPolicy finds it: cfg may not be applied yet.
	at := ""
	if st.Home.State == HomeAt {
		at = st.Home.Key
	}
	prof, _ := cfg.ProfileAt(at)
	text := map[int]string{}
	for _, w := range st.Policies {
		text[w.ID] = w.Text
	}
	out := make([]PolicySwitch, 0, len(cfg.Policies))
	for _, p := range cfg.Policies {
		on := p.Enabled
		if prof != nil {
			on = prof.Has(p.ID)
		}
		out = append(out, PolicySwitch{ID: p.ID, Name: p.Name, On: on, FolderOff: !cfg.FolderOn(p), Text: text[p.ID]})
	}
	return out
}

// SetPolicy switches a policy on or off: in the profile that runs, or
// by its own switch while none does.
func (d *Daemon) SetPolicy(id int, on bool) error {
	_, err := d.changeConfig(func() (*config.Config, error) {
		d.mu.Lock()
		cur, at := d.latestLocked(), ""
		if d.home.State == HomeAt {
			at = d.home.Key
		}
		d.mu.Unlock()
		// A copy: the running one is read without a lock.
		b, err := json.Marshal(cur)
		if err != nil {
			return nil, err
		}
		cfg := config.Default()
		if err := json.Unmarshal(b, cfg); err != nil {
			return nil, err
		}
		i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == id })
		if i < 0 {
			return nil, errNoPolicy
		}
		if prof, _ := cfg.ProfileAt(at); prof != nil {
			if prof.Has(id) == on {
				return nil, nil
			}
			if on {
				prof.Policies = append(prof.Policies, id)
			} else {
				prof.Policies = slices.DeleteFunc(prof.Policies, func(x int) bool { return x == id })
			}
			return cfg, nil
		}
		if cfg.Policies[i].Enabled == on {
			return nil, nil
		}
		cfg.Policies[i].Enabled = on
		return cfg, nil
	})
	return err
}

// controlRoutes adds the API above to mux.
func controlRoutes(mux *http.ServeMux, d controlAPI) {
	view := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, errNoController):
			fail(w, http.StatusNotFound, err.Error())
		case err != nil:
			fail(w, http.StatusBadRequest, err.Error())
		default:
			writeJSON(w, d.Control())
		}
	}
	mux.HandleFunc("GET /v1/control", func(w http.ResponseWriter, r *http.Request) { view(w, nil) })
	mux.HandleFunc("PUT /v1/control", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			On   *bool `json:"on"`
			Port int   `json:"port"`
		}
		if !readJSON(w, r, &q) {
			return
		}
		if q.On == nil {
			fail(w, http.StatusBadRequest, `say "on": true or false`)
			return
		}
		view(w, d.SetControl(*q.On, q.Port))
	})
	mux.HandleFunc("DELETE /v1/control/controllers/{name}", func(w http.ResponseWriter, r *http.Request) {
		view(w, d.RemoveController(r.PathValue("name")))
	})
	pairRoutes(mux, "/v1/control/pair", d.ControlPairWait, d.ControlPairStatus, d.ControlPairAnswer, d.ControlPairCancel)

	mux.HandleFunc("GET /v1/policies", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, d.Policies()) })
	mux.HandleFunc("POST /v1/policies/{id}", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			On *bool `json:"on"`
		}
		if !readJSON(w, r, &q) {
			return
		}
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			fail(w, http.StatusNotFound, errNoPolicy.Error())
			return
		}
		if q.On == nil {
			fail(w, http.StatusBadRequest, `say "on": true or false`)
			return
		}
		switch err := d.SetPolicy(id, *q.On); {
		case errors.Is(err, errNoPolicy):
			fail(w, http.StatusNotFound, err.Error())
		case err != nil:
			fail(w, http.StatusBadRequest, err.Error())
		default:
			writeJSON(w, d.Policies())
		}
	})
}

// readJSON reads a small request; false: it has answered already.
func readJSON(w http.ResponseWriter, r *http.Request, to any) bool {
	return readUpTo(w, r, 1<<12, to)
}

// readUpTo is readJSON for bodies of up to most bytes.
func readUpTo(w http.ResponseWriter, r *http.Request, most int64, to any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, most)).Decode(to); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}
