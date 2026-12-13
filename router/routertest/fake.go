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
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"

	"github.com/irisariuan/snake-core/router"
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
	// HideDSCP makes the router answer -1 for the DSCP value it saw, as
	// a network that strips the value (or an old kernel) would.
	hide bool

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
		closed := f.copyClosed
		f.mu.Unlock()
		if closed {
			http.Error(w, `{"error":"copying is closed on the router: press \"Let a device copy\""}`, 403)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"policies": string(body), "key": f.PublicKey(),
			"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(f.Key, []byte("snake-client-policies-v1\n"+nonce+"\n"+string(body)))),
		})
	})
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
				ok = ok || p.ID == fl.Policy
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

// CloseCopying makes the router refuse to give its policies (true), as
// a router does until its owner opens copying, or give them (false).
func (f *Fake) CloseCopying(closed bool) {
	f.mu.Lock()
	f.copyClosed = closed
	f.mu.Unlock()
}

// Close stops it.
func (f *Fake) Close() { f.srv.Close() }
