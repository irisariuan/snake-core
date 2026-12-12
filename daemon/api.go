package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/snakey"
)

// Handler serves the local API:
//
//	GET  /v1/status    tunnels, totals
//	GET  /v1/config    the configuration (holds tunnel keys)
//	PUT  /v1/config    validate, save and apply a configuration
//	POST /v1/home/check  look at the network again now (connected mode) -> status
//	POST /v1/snakey/import  {"invite":"snakey-invite:...","name":"this device"} -> {"conf","pin"}
//	GET  /v1/records   the newest decided connections
//	POST /v1/test      {"app":"/path","id":"bundle.id","name":"host","dst":"1.2.3.4"} -> verdict
//
// It has no login of its own: it listens on a unix socket only its owner
// can open.
func (d *Daemon) Handler() http.Handler {
	return handler(d)
}

// api is what the local API is served from: a running Daemon, or the
// configuration file alone (Offline).
type api interface {
	Status() Status
	Config() *config.Config
	SetConfig(*config.Config) error
	CheckHome(context.Context) HomeStatus
	Copies(context.Context) (Copies, error)
	Records() []engine.Record
	Test(app config.App, name string, dst netip.Addr) (decide.Verdict, error)
}

func handler(d api) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, d.Status()) })
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, d.Config()) })
	mux.HandleFunc("PUT /v1/config", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg := config.Default()
		if err := json.Unmarshal(body, cfg); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := d.SetConfig(cfg); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, d.Status())
	})
	mux.HandleFunc("POST /v1/home/check", func(w http.ResponseWriter, r *http.Request) {
		d.CheckHome(r.Context())
		writeJSON(w, d.Status())
	})
	// The policies the router of this network lets the device copy
	// (GET), and those of them by name turned into policies of this
	// device (POST {"names": [...]}; none: all). Nothing is saved: the
	// app adds the policies through PUT /v1/config.
	mux.HandleFunc("GET /v1/home/copies", func(w http.ResponseWriter, r *http.Request) {
		c, err := d.Copies(r.Context())
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, c)
	})
	mux.HandleFunc("POST /v1/home/copies", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Names []string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		c, err := d.Copies(r.Context())
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		want := map[string]bool{}
		for _, n := range q.Names {
			want[n] = true
		}
		var pick []router.CopyPolicy
		for _, p := range c.Policies {
			if len(want) == 0 || want[p.Name] {
				pick = append(pick, p)
			}
		}
		writeJSON(w, map[string]any{"policies": CopyPolicies(d.Config(), c.Key, pick)})
	})
	// Makes this device's snakey key and the tunnel's conf from a
	// server's invite. Nothing is saved here: the app adds a tunnel
	// with the conf through PUT /v1/config.
	mux.HandleFunc("POST /v1/snakey/import", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Invite, Name string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		c, err := snakey.Import(q.Invite, q.Name)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, map[string]string{"conf": c.Text(), "pin": c.Pin})
	})
	mux.HandleFunc("GET /v1/records", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, d.Records()) })
	mux.HandleFunc("POST /v1/test", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ App, ID, Name, Dst string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		var dst netip.Addr
		if q.Dst != "" {
			var err error
			if dst, err = netip.ParseAddr(q.Dst); err != nil {
				fail(w, http.StatusBadRequest, "dst is not an address")
				return
			}
		}
		v, err := d.Test(config.App{Path: q.App, ID: q.ID}, q.Name, dst)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, v)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// Listen opens the API's unix socket, usable by uid only (the person's
// account; the daemon itself runs as root). uid < 0 leaves it to root.
func Listen(path string, uid int) (net.Listener, error) {
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	if uid >= 0 {
		if err := os.Chown(path, uid, -1); err != nil {
			ln.Close()
			return nil, err
		}
	}
	return ln, nil
}
