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
	"github.com/irisariuan/snake-hiss/match"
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
	// ledFailed is how long a place is left out where no connection could be opened, if
	// the rule names another one that worked.
	ledFailed = time.Minute
	ledMax    = 256
)

// ledPatience is how long each way to a place may take, for all of its addresses together,
// if the rule names another one to try: the program does not wait for ever.
var ledPatience = 4 * time.Second

// noWay is why a connection was not tried where it was meant to go: that says nothing of
// the place.
type noWay struct{ error }

func (e noWay) Unwrap() error { return e.error }

// unreached reports whether err says that the place did not take the connection, and not
// that the way there is missing.
func unreached(err error) bool {
	var no noWay
	return !errors.As(err, &no) && !errors.Is(err, errHeld) && !errors.Is(err, errKill) && !errors.Is(err, errClosed)
}

// errNoAnswer: a resolver was reached and could not say where a name leads.
var errNoAnswer = errors.New("the resolver could not answer")

var errLed = errors.New("the rules changed while the connection was being redirected")

// ledCache keeps where redirect: rules lead. An entry counts only as long as
// neither the rules nor the tunnels changed.
type ledCache struct {
	mu     sync.Mutex
	m      map[ledKey]ledEntry
	failed map[ledFail]time.Time // until when each is left out
	epoch  int                   // counts forgetFailed
}

// ledFail is a place that a policy's rule leads to and where nothing could be opened.
type ledFail struct {
	policy int
	to     string
	port   int // that is connected to there
}

// An address of a place that did not answer leaves the others this part of the time at least.
const ledPart = 4

// portOf is the port that the redirect of v leads a connection to port to.
func portOf(v decide.Verdict, port uint16) uint16 {
	if v.RedirectPort != 0 {
		return uint16(v.RedirectPort)
	}
	return port
}

// working is v with the first place that is not known to fail as the one to connect to. port
// is that of the connection, 0: that is not known, and one that fails at any port is out.
func (c *ledCache) working(v decide.Verdict, port uint16) decide.Verdict {
	if len(v.Else) == 0 {
		return v
	}
	for _, to := range append([]string{v.Redirect}, v.Else...) {
		if !c.fails(v.Policy, to, portOf(v, port)) {
			return v.Led(to)
		}
	}
	return v
}

func (c *ledCache) fails(policy int, to string, port uint16) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if port != 0 {
		return time.Now().Before(c.failed[ledFail{policy, to, int(port)}])
	}
	for k, until := range c.failed {
		if k.policy == policy && k.to == to && time.Now().Before(until) {
			return true
		}
	}
	return false
}

func (c *ledCache) now() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch
}

// fail keeps that nothing could be opened at port of all. since is now from before that
// was tried: on another network it would say nothing.
func (c *ledCache) fail(policy int, port uint16, all []string, since int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if since != c.epoch {
		return
	}
	if c.failed == nil || len(c.failed) >= ledMax {
		c.failed = map[ledFail]time.Time{}
	}
	for _, to := range all {
		c.failed[ledFail{policy, to, int(port)}] = time.Now().Add(ledFailed)
	}
}

func (c *ledCache) forgetFailed() {
	c.mu.Lock()
	c.failed = nil
	c.epoch++
	c.mu.Unlock()
}

type ledKey struct {
	policy int
	app    string // what refuses a lookup can be for one app
	to     string
	typ    dnsmessage.Type
}

type ledEntry struct {
	chain []string // the name and what it is an alias of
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
		if !v.Leads(to) {
			return false
		}
		v.Redirect, v.RedirectPort, v.Else = "", 0, nil // of the lookup itself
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
func (e *Engine) ledAddrs(ctx context.Context, f decide.Flow, v decide.Verdict, server netip.AddrPort, typ dnsmessage.Type) (_ answer, rec Record, _ error) {
	if a, err := netip.ParseAddr(v.Redirect); err == nil {
		if a.Is4() != (typ == dnsmessage.TypeA) || !e.leadsTo(f.App, a) {
			return answer{ttl: ledLife}, rec, nil
		}
		return answer{addrs: []netip.Addr{a}, ttl: ledLife}, rec, nil
	}
	k := ledKey{v.Policy, sniffKey(f.App), v.Redirect, typ}
	if c, ok := e.led.get(k); ok {
		return answer{chain: c.chain, addrs: c.addrs, ttl: max(time.Until(c.exp), time.Second)}, rec, nil
	}
	name, err := dnsmessage.NewName(v.Redirect + ".")
	if err != nil {
		return answer{}, rec, err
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
		return answer{}, rec, err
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
				return answer{}, rec, errLed
			}
			return answer{}, rec, errors.New(rec.Error)
		}
		if !answered(resp) {
			return answer{}, rec, errNoAnswer
		}
		h, _ := new(dnsmessage.Parser).Start(resp)
		if whole = !h.Truncated; whole {
			break
		}
	}
	a, _ := parseAnswer(resp)
	addrs := slices.DeleteFunc(a.addrs, func(a netip.Addr) bool { return !e.leadsTo(f.App, a) })
	ttl := ledLife
	if len(a.addrs) > 0 {
		ttl = min(max(a.ttl, 5*time.Second), ledLife)
	}
	if whole {
		e.led.put(k, ledEntry{a.chain, addrs, time.Now().Add(ttl), still})
	}
	return answer{chain: a.chain, addrs: addrs, ttl: ttl}, rec, nil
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
		if o.ledTo == "" {
			continue
		}
		if v := plan(o.names); !v.Leads(o.ledTo) {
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
		a, asked, err := e.ledAddrs(ctx, f, r.v, server, qu.Type)
		for _, to := range slices.Clone(r.v.Else) {
			// The next place only where this one has no address at all: else one would be led
			// to one place by IPv4 and to another by IPv6.
			if err == nil && len(a.addrs) == 0 {
				other, _, no := e.ledAddrs(ctx, f, r.v, server, dnsmessage.TypeA+dnsmessage.TypeAAAA-qu.Type)
				if no == nil && len(other.addrs) > 0 || no != nil && !errors.Is(no, errNoAnswer) {
					break
				}
			} else if !errors.Is(err, errNoAnswer) {
				break
			}
			r.v = r.v.Led(to)
			rec.Verdict = r.v
			a, asked, err = e.ledAddrs(ctx, f, r.v, server, qu.Type)
		}
		addrs, ttl := a.addrs, a.ttl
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
			e.learn(ctx, app, known, server, answer{chain: []string{name}, addrs: addrs, ttl: ttl, ledTo: r.v.Redirect}, &rec)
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
// leads, or to the next place that the rule names if it does not open there. r and dst
// become the route and the address it took; the rules refuse
// where it leads when that route is via "block".
func (e *Engine) dialLed(ctx context.Context, f decide.Flow, r *route, network string, dst *netip.AddrPort) (net.Conn, string, bool, error) {
	was := r.v
	all := append([]string{was.Redirect}, was.Else...)
	// The program was given this address for the name by the same rule: it is
	// the one it means, whatever the new name's lookup says by now.
	given, by := dst.Addr().Unmap(), ""
	if len(f.Names) > 0 && e.leadsTo(f.App, given) {
		if by = e.names.ledBy(given, f.Names[0], was); by == "" && f.App.Device != "" {
			by = e.deviceNames(f.App.Device).ledBy(given, f.Names[0], was)
		}
		if i := slices.Index(all, by); i > 0 && !e.led.fails(was.Policy, by, portOf(was, dst.Port())) {
			all = append([]string{by}, slices.Delete(all, i, i+1)...)
		}
	}
	if network == "udp" {
		all = all[:1] // nothing says that it does not arrive
	}
	// One deadline for the lookups and the waits for a tunnel, which must not
	// begin anew each time. dial has its own, which comes on top of it where
	// another place follows.
	ctx, cancel := context.WithTimeout(ctx, e.HoldTimeout+e.DialTimeout+time.Duration(2*(len(all)-1)*(len(was.Tunnels)+1))*ledPatience)
	defer cancel()
	var failed error
	since, asked := e.led.now(), dst.Port()
	for i, to := range all {
		one := netip.Addr{}
		if to == by {
			one = given
		}
		c, via, direct, next, err := e.dialOne(ctx, f, r, was.Led(to), network, dst, one, len(all) > 1, i < len(all)-1)
		if err == nil {
			e.led.fail(was.Policy, portOf(was, asked), all[:i], since)
			return c, via, direct, nil
		}
		failed = cmpErr(failed, err)
		if !next {
			break
		}
	}
	return nil, "block", false, failed
}

// dialOne is dialLed for the place v.Redirect. given is the address that the program was
// given for it, if it was; others: if it does not open there, the other addresses of the
// place are tried too. short: another place follows, so the time is limited. next: it cannot
// be reached there, and that one may be tried.
func (e *Engine) dialOne(ctx context.Context, f decide.Flow, r *route, v decide.Verdict, network string, dst *netip.AddrPort, given netip.Addr, others, short bool) (_ net.Conn, via string, direct, next bool, _ error) {
	server := e.resolverFor(f)
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if !dst.Addr().Unmap().Is4() {
		slices.Reverse(types)
	}
	port := portOf(v, dst.Port())
	patience := ledPatience // of each way
	tries := 0
	next = true
	var failed error
	if given.IsValid() {
		types = append([]dnsmessage.Type{0}, types...) // first without a lookup
	}
	for _, typ := range types {
		var found answer
		var asked Record
		var err error
		switch {
		case typ == 0:
			found.addrs = []netip.Addr{given}
		case given.IsValid() && !others:
			continue
		default:
			found, asked, err = e.ledAddrs(ctx, f, v, server, typ)
		}
		if err != nil {
			failed = cmpErr(failed, fmt.Errorf("%s could not be looked up: %w", v.Redirect, err))
			// At the address that it had for the name it was tried already.
			next = next && (given.IsValid() || errors.Is(err, errNoAnswer))
			if asked.Error == errNobody {
				break // nor for the other family
			}
			continue
		}
		addrs := found.addrs
		// The one the program was given for the name, if it was.
		if i := slices.Index(addrs, dst.Addr().Unmap()); i > 0 {
			addrs = slices.Concat(addrs[i:], addrs[:i])
		}
		if typ != 0 && given.IsValid() {
			addrs = slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return a == given })
		}
		for i, a := range addrs {
			if tries++; tries > ledTries || tries > 1 && ctx.Err() != nil {
				return nil, "block", false, next, failed
			}
			if v, no := e.blocksInto(f, found.chain, a); no {
				failed, next = cmpErr(failed, fmt.Errorf("%s is refused (%s)", a, v.Rule)), false
				continue
			}
			g := f
			g.Lead = a
			way, _ := e.planWaitIf(ctx, g, func(*route) bool { return true })
			way.v = way.v.Led(v.Redirect)
			*r = way
			switch {
			case way.via == "block":
				failed, next = cmpErr(failed, fmt.Errorf("%s is refused (%s)", a, way.v.Rule)), false
				continue
			case way.v.Policy != v.Policy || way.v.Redirect != v.Redirect || way.v.RedirectPort != v.RedirectPort:
				return nil, "block", false, false, errLed
			}
			to := netip.AddrPortFrom(a, port)
			began := time.Now()
			dctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
			ways := time.Duration(max(1, len(way.tuns)))
			if way.thenDirect {
				ways++
			}
			if short {
				left := min(len(addrs)-i, ledTries-tries+1)
				if typ == 0 {
					left = 2 // it may have others
				}
				way.each = max(patience/time.Duration(left), ledPatience/ledPart)
				cancel()
				dctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), way.each*ways)
			}
			c, via, direct, err := e.dial(dctx, way, network, to)
			if err == nil {
				context.AfterFunc(dctx, cancel) // a race goes on (race.go)
				*dst = to
				return c, via, direct, false, nil
			}
			cancel()
			patience -= time.Since(began) / ways
			// A tunnel that is up and does not carry the address, or a router that
			// takes no IPv6, is no reason to wait for a better time.
			never := way.missed && !way.hold || way.router != nil && !a.Is4()
			failed, next = cmpErr(failed, err), next && (never || unreached(err))
		}
	}
	if failed == nil {
		failed = fmt.Errorf("%s has no address", v.Redirect)
	}
	return nil, "block", false, next, failed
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
