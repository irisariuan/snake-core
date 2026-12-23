// Package routertest is a stand-in for the home router's snake API, for
// tests: it answers hello with a signature and records registered
// connections, in the router's own formats.
package routertest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"

	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/shared/follow"
)

// Flow is a registered connection.
type Flow struct {
	Policy int    `json:"policy"`
	Proto  string `json:"proto"`
	Port   int    `json:"port"`
	Dst    string `json:"dst"`
	From   string `json:"-"` // the address the request came from
}

// Fake is a running stand-in router.
type Fake struct {
	Key ed25519.PrivateKey

	mu    sync.Mutex
	info  router.Info
	flows []Flow
	// Copies are what /api/client/policies answers.
	copies []router.CopyPolicy
	// copyClosed makes /api/client/policies refuse, as a router does
	// while its owner has not opened copying.
	copyClosed bool
	// copyIcons, when set, have to be entered (SetCopyIcons).
	copyIcons []int
	// HideDSCP makes the router answer -1 for the DSCP value it saw, as
	// a network that strips the value (or an old kernel) would.
	hide bool

	// Passes: Issue makes the token for a pass request (nil: passes are
	// refused); alive are the passes heartbeats keep.
	Issue     func(router.PassRequest, string) (string, error)
	path      func(policy int) router.Path // nil: an older router
	alive     map[string]bool
	cancelled []string
	passN     int
	beats     int
	follow    following // follow.go

	l   net.Listener
	srv *http.Server
}

type dscpKey struct{}

// Start runs a stand-in router on a loopback port.
func Start(info router.Info) (*Fake, error) { return StartAt("127.0.0.1:0", info) }

// StartAt runs a stand-in router on the given address.
func StartAt(addr string, info router.Info) (*Fake, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	l, err := listen(addr)
	if err != nil {
		return nil, err
	}
	f := &Fake{Key: key, info: info, l: l}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/client/hello", func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("nonce")
		f.mu.Lock()
		info, _ := json.Marshal(f.info)
		seen, _ := r.Context().Value(dscpKey{}).(int)
		if f.hide {
			seen = -1
		}
		f.mu.Unlock()
		msg := "snake-client-hello-v1\n" + nonce + "\n" + strconv.Itoa(seen) + "\n" + string(info)
		json.NewEncoder(w).Encode(map[string]any{
			"info": string(info), "seen_dscp": seen, "key": f.PublicKey(),
			"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(f.Key, []byte(msg))),
		})
	})
	mux.HandleFunc("GET /api/client/policies", func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("nonce")
		f.mu.Lock()
		body, _ := json.Marshal(f.copies)
		closed, icons := f.copyClosed, len(f.copyIcons)
		f.mu.Unlock()
		if closed {
			http.Error(w, `{"error":"copying is closed on the router: press \"Let a device copy\""}`, 403)
			return
		}
		if icons > 0 {
			http.Error(w, fmt.Sprintf(`{"error":"enter the icons, or update the app","icons":%d}`, icons), 403)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"policies": string(body), "key": f.PublicKey(),
			"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(f.Key, []byte("snake-client-policies-v1\n"+nonce+"\n"+string(body)))),
		})
	})
	mux.HandleFunc("POST /api/client/policies", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Nonce string
			Icons []int
		}
		if r.Header.Get("X-Snake-Client") == "" || json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, `{"error":"bad request"}`, 400)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case f.copyClosed || len(f.copyIcons) == 0:
			http.Error(w, `{"error":"copying is closed on the router: press \"Let a device copy\""}`, 403)
			return
		case !slices.Equal(req.Icons, f.copyIcons):
			http.Error(w, fmt.Sprintf(`{"error":"those are not the icons","icons":%d}`, len(f.copyIcons)), 403)
			return
		}
		f.copyClosed, f.copyIcons = true, nil // for one device
		body, _ := json.Marshal(f.copies)
		json.NewEncoder(w).Encode(map[string]any{
			"policies": string(body), "key": f.PublicKey(),
			"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(f.Key, []byte("snake-client-policies-v1\n"+req.Nonce+"\n"+string(body)))),
		})
	})
	mux.HandleFunc("POST "+follow.Path, f.serveFollow)
	mux.HandleFunc("POST /api/client/flows", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Snake-Client") == "" {
			http.Error(w, `{"error":"X-Snake-Client header missing"}`, 403)
			return
		}
		var req struct {
			Flows []Flow `json:"flows"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"bad body"}`, 400)
			return
		}
		from, _ := netip.ParseAddrPort(r.RemoteAddr)
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, fl := range req.Flows {
			ok := false
			for _, p := range f.info.Policies {
				ok = ok || p.ID == fl.Policy || slices.ContainsFunc(p.Choices, func(c router.Choice) bool { return c.ID == fl.Policy })
			}
			if !ok {
				http.Error(w, `{"error":"policy is not offered to client apps"}`, 400)
				return
			}
			fl.From = from.Addr().String()
			f.flows = append(f.flows, fl)
		}
		w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("POST /api/client/pass", func(w http.ResponseWriter, r *http.Request) {
		var req router.PassRequest
		if r.Header.Get("X-Snake-Client") == "" || json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, `{"error":"bad request"}`, 400)
			return
		}
		f.mu.Lock()
		issue := f.Issue
		f.passN++
		id := fmt.Sprintf("pass%02d-0123456789", f.passN)
		f.mu.Unlock()
		if issue == nil {
			http.Error(w, `{"error":"no passes"}`, 409)
			return
		}
		tok, err := issue(req, id)
		if err != nil {
			b, _ := json.Marshal(map[string]string{"error": err.Error()})
			http.Error(w, string(b), 409)
			return
		}
		f.mu.Lock()
		if f.alive == nil {
			f.alive = map[string]bool{}
		}
		f.alive[id] = true
		f.mu.Unlock()
		body, _ := json.Marshal(router.Pass{Token: tok, ID: id, Tunnel: "skx1", HeartbeatSeconds: 1, TimeoutSeconds: 3})
		json.NewEncoder(w).Encode(map[string]string{
			"pass": string(body),
			"key":  f.PublicKey(),
			"sig":  base64.StdEncoding.EncodeToString(ed25519.Sign(f.Key, []byte("snake-client-pass-v1\n"+req.Nonce+"\n"+string(body)))),
		})
	})
	mux.HandleFunc("POST /api/client/path", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Policy int    `json:"policy"`
			Nonce  string `json:"nonce"`
		}
		f.mu.Lock()
		path := f.path
		f.mu.Unlock()
		if path == nil || r.Header.Get("X-Snake-Client") == "" || json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, `{"error":"not found"}`, 404)
			return
		}
		body, _ := json.Marshal(path(req.Policy))
		json.NewEncoder(w).Encode(map[string]string{
			"path": string(body),
			"key":  f.PublicKey(),
			"sig":  base64.StdEncoding.EncodeToString(ed25519.Sign(f.Key, []byte("snake-client-path-v1\n"+req.Nonce+"\n"+string(body)))),
		})
	})
	mux.HandleFunc("POST /api/client/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IDs []string `json:"ids"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.beats++
		alive := []string{}
		for _, id := range req.IDs {
			if f.alive[id] {
				alive = append(alive, id)
			}
		}
		f.mu.Unlock()
		json.NewEncoder(w).Encode(map[string][]string{"alive": alive})
	})
	mux.HandleFunc("POST /api/client/pass/cancel", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		delete(f.alive, req.ID)
		f.cancelled = append(f.cancelled, req.ID)
		f.mu.Unlock()
		w.WriteHeader(204)
	})
	f.srv = &http.Server{Handler: mux, ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, dscpKey{}, synDSCP(c))
	}}
	go f.srv.Serve(l)
	return f, nil
}

// Addr is where the stand-in listens.
func (f *Fake) Addr() netip.AddrPort { return netip.MustParseAddrPort(f.l.Addr().String()) }

// PublicKey is the router's key as the app stores it.
func (f *Fake) PublicKey() string {
	return base64.StdEncoding.EncodeToString(f.Key.Public().(ed25519.PublicKey))
}

// SetInfo changes what the router offers.
func (f *Fake) SetInfo(info router.Info) {
	f.mu.Lock()
	f.info = info
	f.mu.Unlock()
}

// HideDSCP makes the router say it cannot tell the DSCP value it saw.
func (f *Fake) HideDSCP(hide bool) {
	f.mu.Lock()
	f.hide = hide
	f.mu.Unlock()
}

// Flows returns the registered connections so far.
func (f *Fake) Flows() []Flow {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Flow(nil), f.flows...)
}

// SetCopies sets the policies the router lets devices copy.
func (f *Fake) SetCopies(c []router.CopyPolicy) {
	f.mu.Lock()
	f.copies = c
	f.mu.Unlock()
}

// SeesDSCP reports whether this system lets the stand-in read the DSCP
// value a connection arrived with.
func SeesDSCP() bool { return seesDSCP }

// SetIssue sets how passes are made (see Fake.Issue).
func (f *Fake) SetIssue(issue func(router.PassRequest, string) (string, error)) {
	f.mu.Lock()
	f.Issue = issue
	f.mu.Unlock()
}

// SetPath sets what the router says of the way behind a policy.
func (f *Fake) SetPath(path func(policy int) router.Path) {
	f.mu.Lock()
	f.path = path
	f.mu.Unlock()
}

// EndPass forgets a pass, as the router does when its far server ends it.
func (f *Fake) EndPass(id string) {
	f.mu.Lock()
	delete(f.alive, id)
	f.mu.Unlock()
}

// Passes reports the live passes, the cancelled ones and how many
// heartbeats came.
func (f *Fake) Passes() (alive, cancelled []string, beats int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id := range f.alive {
		alive = append(alive, id)
	}
	return alive, append([]string(nil), f.cancelled...), f.beats
}

// SetCopyIcons opens copying with icons to enter, good for one device.
func (f *Fake) SetCopyIcons(icons []int) {
	f.mu.Lock()
	f.copyClosed, f.copyIcons = false, icons
	f.mu.Unlock()
}

// CloseCopying makes the router refuse to give its policies (true), as
// a router does until its owner opens copying, or give them (false).
func (f *Fake) CloseCopying(closed bool) {
	f.mu.Lock()
	f.copyClosed = closed
	f.mu.Unlock()
}

// Close stops it.
func (f *Fake) Close() { f.srv.Close() }
