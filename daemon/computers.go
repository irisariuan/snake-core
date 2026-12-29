package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/snakeypair"
)

// The computers this device may manage (package control has the other
// side). They are kept in a file of their own (control.ComputersPath),
// with this device's key for each; apps never see the keys.
//
// API:
//
//	GET    /v1/computers         -> [{"id","name","addr","added", and what it said in its state (control.Known)}]
//	GET    /v1/computers/nearby  computers waiting for a device -> [{"name","addr"}]
//	POST   /v1/computers/pair    {"where":"address or snake-control:…","name":"this device","colors":true} -> {"id","enter"} or {"id","icons"}, as /v1/snakey/pair/join
//	POST   /v1/computers/pair/{id}/answer  {"entered":[…]} or {"match":true} -> the computer, or {"error"}
//	PUT    /v1/computers/{id}    {"name","addr"} (either) -> the computer
//	DELETE /v1/computers/{id}    -> the list
//	*      /v1/remote/{id}/…    the same call as /v1/… on that computer
//
// A call that did not get there answers 502 {"error"}, with
// "refused":true when the computer does not know this device any more.

// computersAPI is a source of the API that manages other computers.
type computersAPI interface {
	computersPath() string
	// computerDial opens connections to them (nil: a plain dial).
	computerDial() dialFunc
}

type dialFunc func(ctx context.Context, addr string) (net.Conn, error)

func (d *Daemon) computersPath() string  { return control.ComputersPath(d.path) }
func (d *Daemon) computerDial() dialFunc { return d.localDial }
func (o *Offline) computersPath() string { return control.ComputersPath(o.path) }
func (o *Offline) computerDial() dialFunc {
	return nil
}

// localDial connects through the real network only, unlike pairDial for
// every name: a computer called by name is on the local network, so a
// name its resolver does not know is not asked of a tunnel's. The system
// looks .local names up itself (mDNS).
func (d *Daemon) localDial(ctx context.Context, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	pn, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return d.sys.DialDirect(ctx, "tcp", netip.AddrPortFrom(ip.Unmap(), uint16(pn)))
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	var ips []netip.Addr
	if !strings.HasSuffix(name, ".local") {
		bare := !strings.Contains(name, ".")
		look, cancel := ctx, context.CancelFunc(func() {})
		if bare { // leaves time for .local below
			look, cancel = context.WithTimeout(ctx, computerDialWait/3)
		}
		ips, err = d.directResolver().LookupNetIP(look, "ip", host)
		cancel()
		if len(ips) == 0 && bare {
			name += ".local" // a computer's bare name
		}
	}
	if len(ips) == 0 && strings.HasSuffix(name, ".local") {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	}
	if err != nil {
		return nil, err
	}
	return dialEach(ctx, ips, uint16(pn), d.sys.DialDirect)
}

// computerPairings is pairings for computers to manage.
var computerPairings joinStore

const (
	// computerDialWait bounds connecting to a computer: it is on the
	// local network or not there.
	computerDialWait = 5 * time.Second
	// computerWait bounds a whole call, computerRead one that changes
	// nothing: a server's change takes long.
	computerWait = 95 * time.Second
	computerRead = 15 * time.Second
	// computerMax is the longest answer passed on: a configuration, which
	// can come back a little longer than it was sent.
	computerMax = configMax + 1<<20
)

func computerRoutes(mux *http.ServeMux, path string, dial dialFunc) {
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		}
	}
	bad := func(w http.ResponseWriter, err error) {
		if errors.Is(err, control.ErrNoComputer) {
			fail(w, http.StatusNotFound, err.Error())
			return
		}
		fail(w, http.StatusBadRequest, err.Error())
	}
	list := func(w http.ResponseWriter) {
		all, err := control.Computers(path)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		out := make([]control.Computer, 0, len(all))
		for _, c := range all {
			out = append(out, c.Public())
		}
		writeJSON(w, out)
	}
	mux.HandleFunc("GET /v1/computers", func(w http.ResponseWriter, r *http.Request) { list(w) })
	mux.HandleFunc("GET /v1/computers/nearby", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, findComputers(r.Context(), 2*time.Second))
	})
	mux.HandleFunc("POST /v1/computers/pair", func(w http.ResponseWriter, r *http.Request) {
		joinPairing(w, r, &computerPairings, func(ctx context.Context, where string, o snakeypair.JoinOptions) (*snakeypair.Joining, error) {
			o.Dial = dial
			return snakeypair.JoinControl(ctx, where, o)
		})
	})
	mux.HandleFunc("POST /v1/computers/pair/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		var q snakeypair.Verdict
		if !readJSON(w, r, &q) {
			return
		}
		j := computerPairings.take(r.PathValue("id"))
		if j == nil {
			fail(w, http.StatusNotFound, "this pairing is over: start again")
			return
		}
		c, err := pairedComputer(path, j, q)
		if err != nil {
			// Wrong icons, or a no on either side, is an outcome, not a failed call.
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, c.Public())
	})
	mux.HandleFunc("PUT /v1/computers/{id}", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Name, Addr string }
		if !readJSON(w, r, &q) {
			return
		}
		if n := strings.TrimSpace(q.Name); n != "" && !snakeypair.GoodName(n) {
			bad(w, snakeypair.ErrBadName)
			return
		}
		c, err := control.ChangeComputer(path, r.PathValue("id"), q.Name, q.Addr)
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, c.Public())
	})
	mux.HandleFunc("DELETE /v1/computers/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := control.RemoveComputer(path, r.PathValue("id")); err != nil {
			bad(w, err)
			return
		}
		list(w)
	})
	mux.HandleFunc("/v1/remote/{id}/{call...}", func(w http.ResponseWriter, r *http.Request) {
		c, err := control.FindComputer(path, r.PathValue("id"))
		if err != nil {
			bad(w, err)
			return
		}
		status := passOn(w, r, c, dial)
		if status == nil {
			return
		}
		if k, err := control.ReadKnown(status); err == nil {
			control.Learn(path, c, k) // only for showing it: next time then
		}
	})
}

func pairedComputer(path string, j *snakeypair.Joining, v snakeypair.Verdict) (control.Computer, error) {
	p, err := j.AnswerControl(v)
	if err != nil {
		return control.Computer{}, err
	}
	c, err := computerOf(p)
	if err != nil {
		return c, err
	}
	return control.AddComputer(path, c)
}

// computerOf is the computer that this device paired with.
func computerOf(p snakeypair.PairedControl) (control.Computer, error) {
	t, err := control.ParseTicket(p.Ticket)
	if err != nil {
		return control.Computer{}, err
	}
	if !snakeypair.GoodName(strings.TrimSpace(t.Name)) {
		t.Name = "" // its address then
	}
	return control.NewComputer(t, p.Host, p.Cert, p.Key), nil
}

// passOn makes the call r names on c and answers what c did. Each call
// has a connection of its own: one kept open would not outlive this
// device's capture starting or stopping, or another network. When that
// was its state, passOn returns it.
func passOn(w http.ResponseWriter, r *http.Request, c control.Computer, dial dialFunc) (status []byte) {
	conf, err := c.TLS()
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return nil
	}
	body, ok := readConfig(w, r)
	if !ok {
		return nil
	}
	wait := computerWait
	if r.Method == http.MethodGet {
		wait = computerRead
	}
	ctx, cancel := context.WithTimeout(r.Context(), wait)
	defer cancel()
	_, call, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/v1/remote/"), "/")
	// The host is a label only: DialTLSContext connects to c.Addr.
	u := "https://computer/v1/" + call
	if r.URL.RawQuery != "" {
		u += "?" + r.URL.RawQuery
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u, bytes.NewReader(body))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return nil
	}
	for _, h := range []string{"Content-Type", "If-Match"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	if call == "server" && r.Method == http.MethodPut {
		// An older helper there knows a revision only as the header.
		rev, err := serverRevision(r)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return nil
		}
		if rev != "" {
			req.Header.Set("If-Match", `"`+rev+`"`)
		}
	}
	var greeted atomic.Bool // it has the pinned key
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, computerDialWait)
			defer cancel()
			conn, err := dial(ctx, c.Addr)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(conn, conf)
			if err := tc.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
			greeted.Store(true)
			return tc, nil
		},
	}
	defer tr.CloseIdleConnections()
	// No redirects: the computer answers itself.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		msg := map[string]any{"error": "cannot reach " + c.Name + " at " + c.Addr + ": is it on, on this network, and does it let devices manage it?"}
		var alert *net.OpError // crypto/tls: the other side refused this key
		switch {
		// Only from the computer itself: before it showed its key, anyone
		// at the address could say so.
		case greeted.Load() && errors.As(err, &alert) && alert.Op == "remote error":
			msg = refusedBy(c)
		case greeted.Load() && ctx.Err() == nil:
			// The alert can be lost when the connection is reset.
			msg["error"] = c.Name + " ended the connection: it may not let this device manage it any more"
		}
		failWith(w, http.StatusBadGateway, msg)
		return nil
	}
	defer resp.Body.Close()
	// WriteHeader panics for some, and the body of a 101 is the bare
	// connection, which ctx does not end.
	if resp.StatusCode < 200 || resp.StatusCode > 599 {
		fail(w, http.StatusBadGateway, "the answer of "+c.Name+" is not valid")
		return nil
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, computerMax+1))
	if err != nil || len(out) > computerMax {
		fail(w, http.StatusBadGateway, "the answer of "+c.Name+" did not arrive whole")
		return nil
	}
	if resp.StatusCode == http.StatusForbidden && !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		// Removed while connected: the computer's API refuses in JSON.
		failWith(w, http.StatusBadGateway, refusedBy(c))
		return nil
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	w.Write(out)
	if call == "status" && r.Method == http.MethodGet && resp.StatusCode == http.StatusOK {
		return out
	}
	return nil
}

func refusedBy(c control.Computer) map[string]any {
	return map[string]any{"refused": true, "error": c.Name + " does not let this device manage it any more: pair again"}
}
