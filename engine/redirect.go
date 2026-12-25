package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/match"
)

// Redirect: rules (decide.Verdict.Redirect): the lookup of the name in front
// is answered with the addresses of where the rule leads, so it also works
// for a name that does not exist, and a connection by that name, or to an
// address the rule is about, is opened to there. Both ask for the new name as
// the rule's policy asks for its names: through its tunnel, or not at all
// where its kill switch says so.

const (
	// ledLife bounds how long an answer that leads elsewhere counts, here
	// and in the program: the rule may be taken back.
	ledLife = time.Minute
	// ledTries is how many addresses a connection tries.
	ledTries = 4
	ledMax   = 256
	// movedFor is how long a site's other name counts for it (ledCache.move).
	movedFor = time.Hour
)

var errLed = errors.New("the rules changed while the connection was being redirected")

// ledCache keeps where redirect: rules lead. An entry counts only as long as
// neither the rules nor the tunnels changed.
type ledCache struct {
	mu sync.Mutex
	m  map[ledKey]ledEntry
	// moved are the sites that send their visitors on to their other name, by
	// ledKey without a type.
	moved map[ledKey]movedTo
}

type movedTo struct {
	name string
	exp  time.Time
}

// name is the site that v leads an app's connection to: the one its rule
// names, or that one's other name.
func (c *ledCache) name(app config.App, v decide.Verdict) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if m, ok := c.moved[ledKey{policy: v.Policy, app: sniffKey(app), to: v.Redirect}]; ok && time.Now().Before(m.exp) {
		return m.name
	}
	return v.Redirect
}

// move notes that where v leads an app, the site sends it on to to
// (mitm.Request.Moved).
func (c *ledCache) move(app config.App, v decide.Verdict, to string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.moved == nil || len(c.moved) >= ledMax {
		c.moved = map[ledKey]movedTo{}
	}
	c.moved[ledKey{policy: v.Policy, app: sniffKey(app), to: v.Redirect}] = movedTo{to, time.Now().Add(movedFor)}
	return true
}

type ledKey struct {
	policy int
	app    string // what refuses a lookup can be for one app
	to     string
	typ    dnsmessage.Type
}

type ledEntry struct {
	addrs []netip.Addr
	exp   time.Time
	still func() bool
}

func (c *ledCache) get(k ledKey) (ledEntry, bool) {
	c.mu.Lock()
	e, ok := c.m[k]
	c.mu.Unlock()
	return e, ok && time.Now().Before(e.exp) && e.still()
}

func (c *ledCache) put(k ledKey, e ledEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= ledMax {
		c.m = map[ledKey]ledEntry{}
	}
	c.m[k] = e
}

// ledFlow is a flow that a redirect: rule leads to to.
type ledFlow struct {
	decide.Flow
	to string
}

// planLed plans the lookup of to, where a redirect: rule leads f. ok is
// false when none does any more, or its policy blocks.
func (e *Engine) planLed(ctx context.Context, f decide.Flow, to string) (route, bool) {
	r, ok := e.planWaitIf(ctx, f, func(r *route) bool {
		still := e.unchanged()
		v := e.planOr(f, false).v
		if v.Redirect != to {
			return false
		}
		v.Redirect = "" // of the lookup itself
		e.mu.RLock()
		*r = e.weighLocked(e.routeLocked(v, netip.Addr{}), decide.Flow{Lookup: true})
		e.mu.RUnlock()
		r.still = still
		return true
	})
	return r, ok && r.via != "block"
}

// ledAddrs are the addresses of one family of where a redirect: rule leads f:
// v is the verdict that says so. rec is the record of a lookup, if one was
// needed; no error and no address: there are none.
func (e *Engine) ledAddrs(ctx context.Context, f decide.Flow, v decide.Verdict, server netip.AddrPort, typ dnsmessage.Type) (_ []netip.Addr, ttl time.Duration, rec Record, _ error) {
	if a, err := netip.ParseAddr(v.Redirect); err == nil {
		if a.Is4() != (typ == dnsmessage.TypeA) || !e.leadsTo(f.App, a) {
			return nil, ledLife, rec, nil
		}
		return []netip.Addr{a}, ledLife, rec, nil
	}
	site := e.led.name(f.App, v)
	k := ledKey{v.Policy, sniffKey(f.App), site, typ}
	if c, ok := e.led.get(k); ok {
		return c.addrs, max(time.Until(c.exp), time.Second), rec, nil
	}
	name, err := dnsmessage.NewName(site + ".")
	if err != nil {
		return nil, 0, rec, err
	}
	var id [2]byte
	rand.Read(id[:])
	// EDNS0 for answers over 512 bytes.
	var opt dnsmessage.ResourceHeader
	_ = opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions:   []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}}
	msg, err := q.Pack()
	if err != nil {
		return nil, 0, rec, err
	}
	still := e.unchanged()
	var resp []byte
	whole := false
	for _, network := range []string{"udp", "tcp"} {
		cut, was := resp, rec
		some, _ := parseAnswer(cut)
		resp, rec = e.answerIn(ctx, time.Now(), f.App, server, network, msg, &ledFlow{f, v.Redirect}, 2)
		if len(some.addrs) > 0 && !answered(resp) {
			resp, rec, whole = cut, was, true // better than none
			break
		}
		if resp == nil {
			if rec.Error == "" {
				return nil, 0, rec, errLed
			}
			return nil, 0, rec, errors.New(rec.Error)
		}
		if !answered(resp) {
			return nil, 0, rec, errors.New("the resolver could not answer")
		}
		h, _ := new(dnsmessage.Parser).Start(resp)
		if whole = !h.Truncated; whole {
			break
		}
	}
	a, _ := parseAnswer(resp)
	addrs := slices.DeleteFunc(a.addrs, func(a netip.Addr) bool { return !e.leadsTo(f.App, a) })
	ttl = ledLife
	if len(a.addrs) > 0 {
		ttl = min(max(a.ttl, 5*time.Second), ledLife)
	}
	if whole {
		e.led.put(k, ledEntry{addrs, time.Now().Add(ttl), still})
	}
	return addrs, ttl, rec, nil
}

// answered: resp says which addresses there are, or that there are none.
func answered(resp []byte) bool {
	h, err := new(dnsmessage.Parser).Start(resp)
	return err == nil && (h.RCode == dnsmessage.RCodeSuccess || h.RCode == dnsmessage.RCodeNameError)
}

// leadsTo reports whether app may be led to a: not to this device itself,
// an address only the capture has, or another VPN client.
func (e *Engine) leadsTo(app config.App, a netip.Addr) bool {
	return match.CanLeadTo(a) && !slices.Contains(e.virtual, a.Unmap()) && !(app.Device != "" && (e.isClient(a) || e.isOwn(a)))
}

// ledNames are the names of addr, which en is about, by the last lookup, but the name a redirect: rule leads there where no rule is
// about the other. A redirect always makes two names share their addresses,
// and what the rule's policy carries must not go out another way because the
// other was looked up since.
func (e *Engine) ledNames(app config.App, en nameEntry, addr netip.Addr) []string {
	plan := func(chain []string) decide.Verdict {
		return e.planOr(decide.Flow{App: app, Names: chain, Dst: addr}, false).v
	}
	if len(en.names) == 0 || en.ledTo != "" {
		return en.names
	}
	for _, o := range en.others {
		if o.ledTo == "" || plan(o.names).Redirect != o.ledTo {
			continue // the rule is gone, or leads elsewhere now
		}
		// What takes the address whatever its name says nothing about the name.
		if v, bare := plan(en.names), plan(nil); !v.Matched || v.Policy == bare.Policy && v.Rule == bare.Rule {
			return o.names
		}
		break
	}
	return en.names
}

// answerLed answers a lookup of name, which r's redirect: rule leads
// elsewhere. done is false for a question that is not about where to connect.
func (e *Engine) answerLed(ctx context.Context, start time.Time, app config.App, server netip.AddrPort, network string, q []byte, name string, r route) (resp []byte, rec Record, done bool) {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil, rec, false
	}
	qu, err := p.Question()
	if err != nil {
		return nil, rec, false
	}
	rec = Record{Time: start, Network: network, App: app, Dst: server.String(), Name: name, Verdict: r.v, Via: r.via, Lookup: true}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true}, Questions: []dnsmessage.Question{qu}}
	switch qu.Type {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA:
		f := decide.Flow{App: app, Names: []string{name}, Lookup: true}
		addrs, ttl, asked, err := e.ledAddrs(ctx, f, r.v, server, qu.Type)
		if asked.Lookup {
			rec.Via, rec.Resolver = asked.Via, asked.Resolver
		} else if len(r.tuns) > 0 && rec.Via == "" {
			rec.Via = r.tuns[0].id
		}
		if err != nil {
			rec.Error = err.Error()
			e.recordLookup(rec)
			return nil, rec, true
		}
		rh := dnsmessage.ResourceHeader{Name: qu.Name, Type: qu.Type, Class: qu.Class, TTL: uint32(ttl / time.Second)}
		for _, a := range addrs {
			var body dnsmessage.ResourceBody = &dnsmessage.AAAAResource{AAAA: a.As16()}
			if qu.Type == dnsmessage.TypeA {
				body = &dnsmessage.AResource{A: a.As4()}
			}
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: rh, Body: body})
		}
		if len(addrs) > 0 {
			known := e.names
			if app.Device != "" {
				known = e.deviceNames(app.Device)
			}
			e.learn(app, known, server, answer{chain: []string{name}, addrs: addrs, ttl: ttl, ledTo: r.v.Redirect}, &rec)
		}
	case typeSVCB, typeHTTPS:
		// They would lead to the servers of the old name, with its keys
		// for a hidden name (ECH): there are none.
	default:
		return nil, rec, false
	}
	if resp, err = m.Pack(); err != nil {
		return nil, rec, false
	}
	e.recordLookup(rec)
	return resp, rec, true
}

const (
	typeSVCB  dnsmessage.Type = 64
	typeHTTPS dnsmessage.Type = 65
)

// dialLed opens the connection of f to where the redirect: rule that r names
// leads. r and dst become the route and the address it took; the rules refuse
// where it leads when that route is via "block".
func (e *Engine) dialLed(ctx context.Context, f decide.Flow, r *route, network string, dst *netip.AddrPort) (net.Conn, string, bool, error) {
	was := r.v
	// One deadline for the lookups and the waits for a tunnel, which must not
	// begin anew each time. dial has its own.
	ctx, cancel := context.WithTimeout(ctx, e.HoldTimeout+e.DialTimeout)
	defer cancel()
	server := e.resolverFor(f)
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if !dst.Addr().Unmap().Is4() {
		slices.Reverse(types)
	}
	// The program was given this address for the name by the same rule: it is
	// the one it means, whatever the new name's lookup says by now, unless the
	// site has sent it on to another name since.
	var given netip.Addr
	if a := dst.Addr().Unmap(); e.led.name(f.App, was) == was.Redirect && len(f.Names) > 0 && e.leadsTo(f.App, a) &&
		(e.names.wasLed(a, f.Names[0], was.Redirect) || f.App.Device != "" && e.deviceNames(f.App.Device).wasLed(a, f.Names[0], was.Redirect)) {
		given = a
	}
	tries := 0
	var failed error
	for _, typ := range types {
		if given.IsValid() && given.Is4() != (typ == dnsmessage.TypeA) {
			continue
		}
		addrs, asked, err := []netip.Addr{given}, Record{}, error(nil)
		if !given.IsValid() {
			addrs, _, asked, err = e.ledAddrs(ctx, f, was, server, typ)
		}
		if err != nil {
			failed = cmpErr(failed, fmt.Errorf("%s could not be looked up: %w", was.Redirect, err))
			if asked.Error == errNobody {
				break // nor for the other family
			}
			continue
		}
		// The one the program was given for the name, if it was.
		if i := slices.Index(addrs, dst.Addr().Unmap()); i > 0 {
			addrs = slices.Concat(addrs[i:], addrs[:i])
		}
		for _, a := range addrs {
			if tries++; tries > ledTries || tries > 1 && ctx.Err() != nil {
				return nil, "block", false, failed
			}
			g := f
			g.Lead = a
			next, _ := e.planWaitIf(ctx, g, func(*route) bool { return true })
			*r = next
			switch {
			case next.via == "block":
				failed = cmpErr(failed, fmt.Errorf("%s is refused (%s)", a, next.v.Rule))
				continue
			case next.v.Policy != was.Policy || next.v.Redirect != was.Redirect:
				return nil, "block", false, errLed
			}
			to := netip.AddrPortFrom(a, dst.Port())
			c, via, direct, err := e.dial(context.WithoutCancel(ctx), next, network, to)
			if err == nil {
				*dst = to
				return c, via, direct, nil
			}
			failed = cmpErr(failed, err)
		}
	}
	if failed == nil {
		failed = fmt.Errorf("%s has no address", was.Redirect)
	}
	return nil, "block", false, failed
}

// cmpErr is the first error.
func cmpErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// resolverFor is the resolver to ask for f where no tunnel has its own: the
// one its name was looked up at, else the system's. Not valid: none is known.
func (e *Engine) resolverFor(f decide.Flow) netip.AddrPort {
	if f.App.Device == "" && len(f.Names) > 0 {
		if s, ok := e.names.resolverOf(f.Names[0]); ok {
			return s
		}
	}
	for _, a := range e.ownResolvers() {
		return netip.AddrPortFrom(a.Unmap(), 53)
	}
	return netip.AddrPort{}
}
