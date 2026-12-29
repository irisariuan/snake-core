package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/dnslookup"
)

// The ways a lookup can go, besides a tunnel's id.
const (
	lookupPolicies = "" // where the policies send it, as a program's
	lookupDirect   = "direct"
)

// lookupWait is how long a lookup may take in all; the apps give up after
// 30 s.
const lookupWait = 20 * time.Second

// tunnelResolver is asked through a tunnel whose server names no
// resolver, when the person gives none.
var tunnelResolver = netip.MustParseAddr("1.1.1.1")

// Lookup is what POST /v1/lookup asks for.
type Lookup struct {
	Name string // or an IP address, for its name
	Type string // A, AAAA, MX...; "": A
	// Via is "", "direct" or a tunnel's id.
	Via string
	// Server is the resolver to ask, an IP address with an optional
	// port; "": the network's own, or through a tunnel the tunnel's.
	Server string
}

// Lookup asks DNS one question and returns the whole answer. It never
// goes another way than the one asked for.
func (d *Daemon) Lookup(ctx context.Context, q Lookup) (dnslookup.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupWait)
	defer cancel()
	var server netip.AddrPort
	var err error
	if strings.TrimSpace(q.Server) != "" {
		if server, err = dnslookup.Server(q.Server); err != nil {
			return dnslookup.Result{}, err
		}
	} else if q.Via == lookupPolicies || q.Via == lookupDirect {
		if server, err = d.ownResolver(); err != nil {
			return dnslookup.Result{}, err
		}
	}
	if q.Via == lookupPolicies && server.Port() != 53 {
		// A program's packets to another port are no lookup to the
		// engine but a connection, with other rules.
		return dnslookup.Result{}, errors.New("a lookup sent as the policies say goes to port 53: choose a tunnel or a direct lookup for another port")
	}
	if q.Via == lookupDirect || q.Via == "block" {
		// An id that Result.Via uses for something else. The apps and
		// newID no longer give it.
		if t, ok := d.Config().Tunnel(q.Via); ok {
			return dnslookup.Result{}, fmt.Errorf("the tunnel %q has an id with another meaning here: add it again under another name", config.Tunnel{Name: t.Name, Type: t.Type}.Label())
		}
	}
	var ask dnslookup.Asker
	via, policy := q.Via, ""
	var asked netip.AddrPort
	switch q.Via {
	case lookupPolicies:
		ask = func(ctx context.Context, network string, b []byte) ([]byte, error) {
			resp, rec := d.eng.AskOwn(ctx, server, network, b)
			via, policy = rec.Via, rec.Verdict.PolicyName
			asked = rec.Resolver
			if resp == nil {
				if rec.Error == "" {
					rec.Error = "no answer"
				}
				return nil, errors.New(rec.Error)
			}
			return resp, nil
		}
	case lookupDirect:
		ask = dnslookup.Over(func(ctx context.Context, network string) (net.Conn, error) {
			asked = server
			return d.sys.DialDirect(ctx, network, server)
		})
	default:
		t, err := d.tunnelNow(q.Via)
		if err != nil {
			return dnslookup.Result{}, err
		}
		if !server.IsValid() {
			server = netip.AddrPortFrom(tunnelResolver, 53)
			if own := t.DNS(); len(own) > 0 {
				server = netip.AddrPortFrom(own[0], 53)
			}
		}
		if !t.Has(server.Addr()) {
			return dnslookup.Result{}, fmt.Errorf("the tunnel does not carry connections to %s", server.Addr())
		}
		ask = dnslookup.Over(func(ctx context.Context, network string) (net.Conn, error) {
			asked = server
			return t.DialContext(ctx, network, server.String())
		})
	}
	res := dnslookup.Lookup(ctx, ask, q.Name, q.Type)
	res.Via, res.PolicyName = via, policy
	if asked.IsValid() {
		res.Server = asked.String()
	}
	return res, nil
}

// tunnelNow is the running tunnel id.
func (d *Daemon) tunnelNow(id string) (engine.Tunnel, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t, ok := d.tunnels[id]; ok {
		return t, nil
	}
	if t, ok := d.cfg.Tunnel(id); ok {
		return nil, fmt.Errorf("the tunnel %q is not running", config.Tunnel{Name: t.Name, Type: t.Type}.Label())
	}
	return nil, errors.New("there is no such tunnel")
}

// Path: nothing is asked while nothing is routed.
func (o *Offline) Path(context.Context, int) (Path, error) {
	return Path{Text: "Routing is stopped.", Hops: []PathHop{}}, nil
}

// ExitPath is like Path.
func (o *Offline) ExitPath(ctx context.Context, _ string) (Path, error) { return o.Path(ctx, 0) }

// TunnelPath is like Path.
func (o *Offline) TunnelPath(ctx context.Context, _ string) (Path, error) { return o.Path(ctx, 0) }

// Lookup: nothing is asked while nothing is routed.
func (o *Offline) Lookup(context.Context, Lookup) (dnslookup.Result, error) {
	return dnslookup.Result{}, errors.New("routing is stopped")
}
