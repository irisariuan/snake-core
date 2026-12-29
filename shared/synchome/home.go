package synchome

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"time"

	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// DefaultPort is the TCP port that the devices connect to.
const DefaultPort = 7447

// HomeOptions of a Home.
type HomeOptions struct {
	// Dir is the folder of the document, Path the file with the settings: who
	// may sync, and this side's key.
	Dir, Path string
	// Tunnels says how devices know their tunnels to this side (nil: none).
	Tunnels func() Tunnels
	// SaveEvery is how far apart what the devices leave here is saved at least
	// (0: each time at once), for a router, whose memory wears with each write.
	// If the power goes meanwhile, the devices bring it again. Most is the
	// largest document (0: MaxData, which is the most).
	SaveEvery time.Duration
	Most      int
	// Manager has what the program gives to it: Name, Waits, Pair, Changed,
	// This, Restart and in Options all but the Handler. The rest is set here.
	Manager control.ManagerOptions
}

// Home is a home device: the Store, and the devices that may use it. They pair
// by icons for this alone (pair.Sync), and have no right to manage it.
type Home struct {
	*control.Manager
	Store *Store
	name  func() string
	logf  func(string, ...any)
}

// NewHome makes one that is off until Start.
func NewHome(o HomeOptions) *Home {
	h := &Home{Store: Open(o.Dir), name: o.Manager.Name, logf: o.Manager.Logf}
	if h.logf == nil {
		h.logf = func(string, ...any) {}
	}
	h.Store.every, h.Store.most, h.Store.logf = o.SaveEvery, min(cmp.Or(o.Most, MaxData), MaxData), h.logf
	mux := http.NewServeMux()
	h.Store.Routes(mux, Options{
		Caller: func(ctx context.Context) (Device, bool) {
			d, ok := control.Caller(ctx)
			return Device{Name: d.Name, Pin: d.Pin}, ok
		},
		Name:    h.nameOf,
		Tunnels: o.Tunnels,
		Logf:    o.Manager.Logf,
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fail(w, http.StatusNotFound, "", errors.New("no such call"))
	})
	m := o.Manager
	m.Handler, m.Path, m.Kind, m.Port = mux, o.Path, pair.Sync, DefaultPort
	m.Topic = "sync home"
	m.Words = control.Words{
		First: "let devices sync through %s first",
		Off:   "syncing through %s was switched off",
		Those: "the devices that sync through %s",
		None:  "no such device syncs through %s",
	}
	h.Manager = control.NewManager(m)
	return h
}

// nameOf is what the device with this pin is called here, "" if none has it.
func (h *Home) nameOf(pin string) string {
	all := h.Config().Controllers
	if i := slices.IndexFunc(all, func(c control.Controller) bool { return auth.PinsEqual(c.Pin, pin) }); i >= 0 {
		return all[i].Name
	}
	return ""
}

// Set switches it on or off; port 0 is DefaultPort. What is kept stays when it
// goes off.
func (h *Home) Set(on bool, port int) error {
	if err := h.Manager.Set(on, port); err != nil {
		return err
	}
	if err := h.create(); err != nil {
		return errors.Join(err, h.Manager.Set(false, port))
	}
	return nil
}

// Start loads the settings and listens if it is on (control.Manager.Start).
func (h *Home) Start() {
	h.Manager.Start()
	if err := h.create(); err != nil { // switched on by hand
		h.logf("sync home: %v", err)
	}
}

// Close ends every connection and saves what is not saved yet.
func (h *Home) Close() {
	h.Manager.Close()
	if err := h.Store.Close(); err != nil {
		h.logf("sync home: %v", err)
	}
}

// create makes the folder while it is on and no device is on the list. With
// one, a folder that is gone is damage (HomeView), which the person has to
// know of.
func (h *Home) create() error {
	c := h.Config()
	if !c.On || len(c.Controllers) > 0 {
		return nil
	}
	if err := h.Store.Create(); !errors.Is(err, ErrDamaged) {
		return err
	}
	return nil // seen in HomeView too
}

// used says whether it was ever switched on.
func (h *Home) used() bool { return h.Config().Cert != "" }

// clear begins anew (Store.Clear), unless there never was anything.
func (h *Home) clear() error {
	if !h.used() && !h.Store.made() {
		return nil
	}
	return h.Store.Clear()
}

// HomeView is what the apps show of it.
type HomeView struct {
	On      bool                 `json:"on"`
	Port    int                  `json:"port"`
	Devices []control.Controller `json:"devices"`
	Status  control.Status       `json:"status"`
	// FileError: the settings could not be read (control.View).
	FileError string `json:"file_error,omitempty"`
	// Doc is about what the devices keep here; without a tag nothing yet.
	Doc Info `json:"doc"`
	// Copies are its earlier versions, the newest first.
	Copies []Info `json:"copies"`
	// Link is the name of the link to iCloud that joined last, or was named since.
	Link string `json:"link,omitempty"`
	// Damaged: what is kept cannot be read. The person can put back a copy, if
	// there is one, or begin anew. Trouble says more.
	Damaged bool   `json:"damaged,omitempty"`
	Trouble string `json:"trouble,omitempty"`
}

// View is the settings, without the key, and the state.
func (h *Home) View() HomeView {
	m := h.Manager.View()
	v := HomeView{On: m.On, Port: m.Port, Devices: m.Controllers, Status: m.Status, FileError: m.FileError, Copies: []Info{}}
	if !h.Store.made() && !h.used() {
		return v
	}
	doc, err := h.Store.Check()
	if err != nil {
		v.Damaged, v.Trouble = errors.Is(err, ErrDamaged), err.Error()
	}
	v.Doc = doc
	if all, err := h.Store.Copies(); err == nil {
		v.Copies = all
	}
	if pin, err := h.Store.Link(); err == nil && pin != "" {
		v.Link = h.nameOf(pin)
	}
	return v
}

// LocalRoutes adds the calls of the apps on the home device itself, never for
// others:
//
//	GET    /v1/sync/home  -> HomeView
//	PUT    /v1/sync/home  {"on":true,"port":7447} -> the same
//	DELETE /v1/sync/home/devices/{name}  it syncs here no more -> the same
//	POST   /v1/sync/home/restore  {"tag"} puts back a copy -> the same
//	POST   /v1/sync/home/clear    forgets the document and its copies -> the same
//	*      /v1/sync/home/pair     waits for a device (control.PairRoutes)
func (h *Home) LocalRoutes(mux *http.ServeMux) {
	const path = "/v1/sync/home"
	view := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, control.ErrNoController), errors.Is(err, ErrNoCopy):
			fail(w, http.StatusNotFound, "", err)
		case err != nil:
			fail(w, http.StatusBadRequest, "", err)
		default:
			writeJSON(w, http.StatusOK, h.View())
		}
	}
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) { view(w, nil) })
	mux.HandleFunc("PUT "+path, func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			On   *bool `json:"on"`
			Port int   `json:"port"`
		}
		if !readJSON(w, r, 1<<12, &q) {
			return
		}
		if q.On == nil {
			fail(w, http.StatusBadRequest, "", errors.New(`say "on": true or false`))
			return
		}
		view(w, h.Set(*q.On, q.Port))
	})
	mux.HandleFunc("DELETE "+path+"/devices/{name}", func(w http.ResponseWriter, r *http.Request) {
		view(w, h.Remove(r.PathValue("name")))
	})
	mux.HandleFunc("POST "+path+"/restore", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Tag string `json:"tag"`
		}
		if !readJSON(w, r, 1<<12, &q) {
			return
		}
		_, err := h.Store.Restore(q.Tag, h.name())
		view(w, err)
	})
	mux.HandleFunc("POST "+path+"/clear", func(w http.ResponseWriter, r *http.Request) {
		view(w, h.clear())
	})
	control.PairRoutes(mux, path+"/pair", h.Manager)
}

// Paths are the usual places beside the configuration at path.
func Paths(path string) (dir, settings string) {
	dir = filepath.Dir(path)
	return filepath.Join(dir, "sync-home"), filepath.Join(dir, "sync-home.json")
}
