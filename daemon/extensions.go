package daemon

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/keep"
	"github.com/irisariuan/snake-core/shared/inspect"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Extensions (package shared/extension). Their code is in the settings, which
// may come from another device; which code may run is in a file of this device
// (package keep), which is in no answer to a computer that manages this one.
//
// API, for the apps here only: /v1/extensions, see keep.Routes. A "record" to
// try code with is one of GET /v1/records.

// ExtensionStatus says how an extension does, without a word of its own.
type ExtensionStatus = keep.Status

// readExtensions reads which may run, without anything to run them.
func readExtensions(path string, cfg *config.Config, logf func(string, ...any)) *keep.Keeper {
	return keep.Read(filepath.Dir(path), cfg.Extensions, logf)
}

func newExtensions(path string, logf func(string, ...any)) *keep.Keeper {
	return keep.New(filepath.Dir(path), false, logf)
}

// codes are the extensions of the newest settings.
func (d *Daemon) codes() []config.Extension { return d.Config().Extensions }

// statusFor is the status for who asks: a computer that manages this one does
// not learn which extensions the person here allowed.
func statusFor(r *http.Request, d api) Status {
	s := d.Status()
	if control.FromController(r) {
		s.Extensions = nil
	}
	return s
}

// CloseExtensions ends the extensions and saves what they stored, before
// another may change that file. Close does it too.
func (d *Daemon) CloseExtensions() { d.ext.Close() }

func (d *Daemon) withExtensions(f func(*keep.Keeper)) { f(d.ext) }

// told asks a function that an extension declares about an app's connection to a site
// that Snake opens (intercept.Proxy).
func (d *Daemon) told(app config.App, site string, q *hiss.Call) ruleset.Told {
	return d.eng.Told(decide.Flow{App: app, Names: []string{site}}, q)
}

// lookingAt is who says what the functions of extensions would answer about a request
// that was there before.
func lookingAt(x *keep.Keeper, of func(decide.Flow) extension.Connection, app config.App, site string) func(q *hiss.Call) ruleset.Told {
	look := x.Look()
	c := of(decide.Flow{App: app, Names: []string{site}})
	return func(q *hiss.Call) ruleset.Told { return look.Told(q, c) }
}

func (d *Daemon) started(app config.App, site, name string, all []extension.Start) {
	d.eng.Started(decide.Flow{App: app, Names: []string{site}}, name, all)
}

func (d *Daemon) connectionOf(f decide.Flow) extension.Connection { return d.eng.ConnectionOf(f) }

func (o *Offline) connectionOf(f decide.Flow) extension.Connection { return engine.ConnectionOf(f) }

// withExtensions reads them for each call: a helper that ran since may have
// changed the file. A process starts only when one is asked something.
func (o *Offline) withExtensions(f func(*keep.Keeper)) {
	x := newExtensions(o.path, func(string, ...any) {}) // the app asks often
	defer x.Close()
	x.File = o.ext
	if z := o.zone.Load(); z != nil {
		x.Host.SetZone(z)
	}
	x.Set(o.Config().Extensions)
	f(x)
}

// keepExtensions puts back the extensions that settings sent as body lack
// because the app does not know them. One that removes the last sends an empty
// list.
func keepExtensions(body []byte, was, now *config.Config) {
	var sent struct{ Extensions *json.RawMessage }
	if len(was.Extensions) > 0 && json.Unmarshal(body, &sent) == nil && sent.Extensions == nil {
		now.Extensions = was.Extensions
	}
}

func extensionRoutes(mux *http.ServeMux, d api) {
	here := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if control.FromController(r) { // controlled does not let them come here either
				fail(w, http.StatusForbidden, onlyHere)
				return
			}
			h(w, r)
		}
	}
	keep.Routes(mux, "/v1/extensions", here, keep.API{
		With: d.withExtensions,
		Record: func(b json.RawMessage) (c extension.Connection, _ error) {
			var r triedRecord
			if err := json.Unmarshal(b, &r); err != nil {
				return c, err
			}
			f, err := r.flow()
			if err != nil {
				return c, err
			}
			return d.connectionOf(f), nil
		},
		Event: func(id uint64) (inspect.Event, bool) { return d.mitmProxy().Hub.Event(id) },
	})
}

// triedRecord is what matters of an engine.Record.
type triedRecord struct {
	Name, Dst, Network string
	ReverseName        string `json:"reverse_name"`
	App                config.App
	Lookup             bool
}

func (r *triedRecord) flow() (decide.Flow, error) {
	f := decide.Flow{App: r.App, Network: r.Network, Lookup: r.Lookup, Port: 443}
	if r.Name != "" {
		f.Names = []string{r.Name}
	}
	if r.ReverseName != "" {
		f.Reverse = []string{r.ReverseName}
	}
	if r.Lookup { // Dst is the server that was asked
		f.Network = ""
		return f, nil
	}
	dst, err := netip.ParseAddrPort(r.Dst)
	if err != nil {
		return f, errors.New("the address of the connection cannot be read")
	}
	f.Dst, f.Port = dst.Addr(), dst.Port()
	return f, nil
}
