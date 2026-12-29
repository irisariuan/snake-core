package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/irisariuan/snake-core/shared/snakeypair"
)

// The API of a managed computer, the part that every program has:
//
//	GET    /v1/control   -> {"on","port","controllers":[{"name","pin","added"}],"status"}
//	PUT    /v1/control   {"on":true,"port":7446} -> the same; controllers are not changed
//	POST   /v1/control/pair  {"name":"optional","colors":true} wait for a device by icons -> pairing
//	GET    /v1/control/pair  the pairing in progress or last
//	POST   /v1/control/pair/{id}/answer  {"match":true} an older device's icons -> pairing
//	POST   /v1/control/pair/{id}/cancel  -> pairing
//	DELETE /v1/control/controllers/{name} -> as GET /v1/control
//
// (Routes, never for controllers) and
//
//	GET  /v1/policies       -> [{"id","name","on","folder_off","text"}]
//	POST /v1/policies/{id}  {"on":true} -> the same
//
// (PolicyRoutes). Only says what a controller may call.

// PolicySwitch is a policy's on/off, as it counts now.
type PolicySwitch struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	On   bool   `json:"on"`
	// FolderOff: a folder it is in is off, so it does nothing.
	FolderOff bool `json:"folder_off,omitempty"`
	// Text says how its connections go now.
	Text string `json:"text"`
}

// ErrNoPolicy: no policy has that number.
var ErrNoPolicy = errors.New("no such policy")

type controllerKey struct{}

// FromController: the request came through Only, so it is a controller's
// and not an app's here.
func FromController(r *http.Request) bool { return ForController(r.Context()) }

// ForController reports whether ctx is that of a request that Only let through.
func ForController(ctx context.Context) bool { return ctx.Value(controllerKey{}) != nil }

// Only passes controllers on to h for the patterns (http.ServeMux) that are
// theirs. Everything else is refused, whatever h has.
func Only(h http.Handler, patterns ...string) http.Handler {
	mux := http.NewServeMux()
	for _, p := range patterns {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), controllerKey{}, true)))
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fail(w, http.StatusForbidden, errors.New("this can only be done on the computer itself"))
	})
	return mux
}

// Routes adds the calls that say who may manage this computer.
func (m *Manager) Routes(mux *http.ServeMux) {
	view := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, ErrNoController):
			fail(w, http.StatusNotFound, err)
		case err != nil:
			fail(w, http.StatusBadRequest, err)
		default:
			writeJSON(w, m.View())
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
			fail(w, http.StatusBadRequest, errNoOn)
			return
		}
		view(w, m.Set(*q.On, q.Port))
	})
	mux.HandleFunc("DELETE /v1/control/controllers/{name}", func(w http.ResponseWriter, r *http.Request) {
		view(w, m.Remove(r.PathValue("name")))
	})
	PairRoutes(mux, "/v1/control/pair", m)
}

var errNoOn = errors.New(`say "on": true or false`)

// Pairer waits for one device at a time; id "" is the last wait.
type Pairer interface {
	PairWait(name string, enter bool) (snakeypair.Status, error)
	PairStatus(id string) (snakeypair.Status, error)
	PairAnswer(id string, match bool) (snakeypair.Status, error)
	PairCancel(id string) (snakeypair.Status, error)
}

// PairRoutes adds the calls of a wait for a device under path.
func PairRoutes(mux *http.ServeMux, path string, p Pairer) {
	out := func(w http.ResponseWriter, st snakeypair.Status, err error) {
		switch {
		case errors.Is(err, snakeypair.ErrNoPairing):
			fail(w, http.StatusNotFound, err)
		case err != nil:
			fail(w, http.StatusConflict, err)
		default:
			writeJSON(w, st)
		}
	}
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Name   string
			Colors bool
		}
		if r.ContentLength != 0 && !readJSON(w, r, &q) {
			return
		}
		st, err := p.PairWait(q.Name, q.Colors)
		out(w, st, err)
	})
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		st, err := p.PairStatus("")
		out(w, st, err)
	})
	mux.HandleFunc("POST "+path+"/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Match bool }
		if !readJSON(w, r, &q) {
			return
		}
		st, err := p.PairAnswer(r.PathValue("id"), q.Match)
		out(w, st, err)
	})
	mux.HandleFunc("POST "+path+"/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		st, err := p.PairCancel(r.PathValue("id"))
		out(w, st, err)
	})
}

// PolicyRoutes adds the policies' switches; set returns ErrNoPolicy for a
// number that no policy has.
func PolicyRoutes(mux *http.ServeMux, list func() []PolicySwitch, set func(id int, on bool) error) {
	mux.HandleFunc("GET /v1/policies", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, list()) })
	mux.HandleFunc("POST /v1/policies/{id}", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			On *bool `json:"on"`
		}
		if !readJSON(w, r, &q) {
			return
		}
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			fail(w, http.StatusNotFound, ErrNoPolicy)
			return
		}
		if q.On == nil {
			fail(w, http.StatusBadRequest, errNoOn)
			return
		}
		switch err := set(id, *q.On); {
		case errors.Is(err, ErrNoPolicy):
			fail(w, http.StatusNotFound, err)
		case err != nil:
			fail(w, http.StatusBadRequest, err)
		default:
			writeJSON(w, list())
		}
	})
}

func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}

// readJSON reads a small request; false: it has answered already.
func readJSON(w http.ResponseWriter, r *http.Request, to any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(to); err != nil {
		fail(w, http.StatusBadRequest, err)
		return false
	}
	return true
}
