package daemon

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	"github.com/irisariuan/snake-core/shared/extension/keep"
	"github.com/irisariuan/snake-core/shared/inspect"
	rules "github.com/irisariuan/snake-core/shared/intercept/inspect"
	"github.com/irisariuan/snake-core/shared/tryrule"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// Rules made from requests that the live viewer kept, and tried on them. For
// the apps here only, as all of /v1/mitm/live is:
//
//	POST /v1/mitm/rule  {"id":5,"make":sitelist.Make} -> tryrule.Made, the
//	                    line for a policy's list. Nothing is saved
//	POST /v1/mitm/try   {"id":5,"lines":[…],"content":[…],"policy":{…}}, a policy's list
//	                    and content rules -> tryrule.Result, what they would
//	                    have done. Nothing is sent, saved or counted

// How much of a body rules are tried on: what they look at in real traffic,
// and on a phone what its VPN has memory for.
const (
	tryBody      = 1 << 20
	phoneTryBody = 256 << 10
)

func tryRoutes(mux *http.ServeMux, d mitmAPI) {
	bad := func(w http.ResponseWriter, err error) {
		code := http.StatusBadRequest
		if err == inspect.ErrGone {
			code = http.StatusNotFound
		}
		fail(w, code, err.Error())
	}
	hub := func() *inspect.Hub {
		h := &d.mitmProxy().Hub
		h.Flush(2 * time.Second) // a body that just ended is on its way to its file
		return h
	}
	mux.HandleFunc("POST /v1/mitm/rule", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID   uint64
			Make sitelist.Make
		}
		if !readUpTo(w, r, 1<<20, &q) {
			return
		}
		m, err := tryrule.Make(hub(), q.ID, q.Make)
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, m)
	})
	most, body := int64(draftMax), tryBody
	var one sync.Mutex // each takes the memory of several bodies
	if onPhone() {
		most, body = phoneDraftMax, phoneTryBody
	}
	mux.HandleFunc("POST /v1/mitm/try", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID      uint64
			Lines   []string
			Content []config.ContentRule
			// Policy is the one they are of, as it is edited: "*" stands for
			// its sites. An older app leaves it out.
			Policy *config.Policy
		}
		if !readUpTo(w, r, most, &q) {
			return
		}
		h := hub()
		ev, ok := h.Event(q.ID)
		switch {
		case !ok:
			bad(w, inspect.ErrGone)
			return
		case len(q.Lines) > sitelist.Max || len(q.Content) > config.MaxContentRules:
			fail(w, http.StatusBadRequest, "these are too many rules")
			return
		}
		app, _ := ev.App.(config.App)
		o := tryrule.Options{Lines: q.Lines, Count: len(q.Content), Most: body, Covers: func(apps []string) bool {
			all, err := config.ContentRule{Apps: apps}.AppRules()
			for _, a := range all {
				if a.Match(app) {
					return true
				}
			}
			return err == nil && len(all) == 0
		}}
		if q.Policy != nil && sitelist.HasNamed(q.Lines) {
			o.Sites = append([]string{}, d.Config().NamedSites(*q.Policy)...)
		}
		if config.IsHiss(q.Lines) {
			o.App = app
			if slices.ContainsFunc(q.Lines, func(l string) bool { return strings.Contains(l, "use") }) {
				o.Extensions = ask.Names(d.Config().Extensions)
			}
			if q.Policy != nil {
				o.Rules, _ = d.Config().HissSet(*q.Policy) // nil: "*" has the site
			}
		}
		if set := rules.Compile(q.Content, nil).For(app, ev.Host); set != nil {
			o.Content = set.Rules
		}
		one.Lock()
		res, err := func() (res tryrule.Result, err error) {
			defer one.Unlock()
			if o.Extensions == nil || control.FromController(r) { // as for POST /v1/test
				return tryrule.Try(h, q.ID, o)
			}
			d.withExtensions(func(x *keep.Keeper) {
				o.Call = lookingAt(x, d.connectionOf, app, ev.Host)
				res, err = tryrule.Try(h, q.ID, o)
			})
			return res, err
		}()
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, res)
	})
}
