package engine

import (
	"cmp"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// Calls (WebRTC) of a policy's sites (config.Leak.WebRTC). A call's sound
// and picture go to addresses no site rule names: servers and people the
// page hands to the browser. Sent directly, they would show those the
// address the policy hides. So while an app has a connection a policy
// carries, and callWindow after it, the calls it begins go the policy's
// way too, as on the router.
//
// Every flow of a call begins with a STUN message (RFC 8445 checks each
// address with one before it is used), so the first datagram tells it from
// others. A call whose flow ended (its tunnel restarted, or it was silent)
// goes on in a new one that may begin with sound or picture, so the policy
// of its flows is remembered: it would leave the policy midway. So it would
// if the names and sessions its address got since counted, from the app's
// other connections to the same server: it is judged by the names it began
// with, and of what is known since only what blocks the address counts. What
// a policy of its own covers stays there.

// callWindow is how long after an app's last connection to a policy's
// sites its calls still go that policy's way: the router's session_timeout.
const callWindow = 2 * time.Minute

// callAppsMax bounds the apps remembered; those of the past go first.
const callAppsMax = 256

// callFlowLife is how long the policy of a call's flow is kept after the
// flow began or ended.
const callFlowLife = 10 * time.Minute

// callFlowsMax bounds them.
const callFlowsMax = 1024

// calls is which policy carries the calls of an app. The zero value is
// ready.
type calls struct {
	mu   sync.Mutex
	apps map[string]map[int]*callPolicy
	seq  uint64
	// flows are those of calls, by who had them.
	flows map[quicFlow]callFlow
}

type callFlow struct {
	policy int
	names  []string // decide.Flow.Names when the call began
	unsure bool     // an extension failed when it began
	until  time.Time
}

// keepFlow remembers the call that a flow is of.
func (c *calls) keepFlow(k quicFlow, call callFlow) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, had := c.flows[k]; !had && len(c.flows) >= callFlowsMax {
		for k, f := range c.flows {
			if now.After(f.until) {
				delete(c.flows, k)
			}
		}
		for k := range c.flows {
			if len(c.flows) < callFlowsMax*3/4 {
				break
			}
			delete(c.flows, k)
		}
	}
	if c.flows == nil {
		c.flows = map[quicFlow]callFlow{}
	}
	call.until = now.Add(callFlowLife)
	c.flows[k] = call
}

// flow is what is remembered of the call that k is a flow of, if it is one.
func (c *calls) flow(k quicFlow) (callFlow, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if f, ok := c.flows[k]; ok && time.Now().Before(f.until) {
		return f, true
	}
	return callFlow{}, false
}

type callPolicy struct {
	open  int       // its connections now
	until time.Time // when none is
	seq   uint64    // the latest one
}

func (p *callPolicy) active(now time.Time) bool { return p.open > 0 || now.Before(p.until) }

// callApp is the app a program belongs to: a browser is several programs,
// and the one that makes calls need not be the one that loads pages.
func callApp(a config.App) string {
	if a.Device != "" {
		return a.Device + "\x00"
	}
	p := a.Path
	if len(a.Owners) > 0 {
		p = a.Owners[0]
	}
	switch {
	case p == "":
		p = a.ID
	case runtime.GOOS == "darwin":
		if i := strings.Index(p, ".app/"); i >= 0 {
			p = p[:i]
		}
	case a.Fold:
		p = strings.ToLower(p)
	}
	return "\x00" + p
}

// opened notes a connection of app that v carries, until the result is
// called.
func (c *calls) opened(app config.App, v decide.Verdict) func() {
	if !v.WebRTC || v.Action != config.ActionTunnel && v.Action != config.ActionRouter {
		return func() {}
	}
	k := callApp(app)
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.apps[k] == nil {
		if len(c.apps) >= callAppsMax {
			c.trim(now)
		}
		if c.apps == nil {
			c.apps = map[string]map[int]*callPolicy{}
		}
		c.apps[k] = map[int]*callPolicy{}
	}
	p := c.apps[k][v.Policy]
	if p == nil {
		p = &callPolicy{}
		c.apps[k][v.Policy] = p
	}
	c.seq++
	p.open, p.seq = p.open+1, c.seq
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		p.open--
		p.until = time.Now().Add(callWindow)
	}
}

// trim forgets the apps none of whose policies is active. c.mu is held.
func (c *calls) trim(now time.Time) {
	for k, m := range c.apps {
		for id, p := range m {
			if !p.active(now) {
				delete(m, id)
			}
		}
		if len(m) == 0 {
			delete(c.apps, k)
		}
	}
}

// policies are the policies app connects through, or did lately: that of
// the latest connection first.
func (c *calls) policies(app config.App) (ids []int) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.apps[callApp(app)]
	for i, p := range m {
		if p.active(now) {
			ids = append(ids, i)
		}
	}
	slices.SortFunc(ids, func(a, b int) int { return cmp.Compare(m[b].seq, m[a].seq) })
	return ids
}

// callPolicy is f with the policy that carries it (Flow.As) if it is one of a
// call, else f: of those the app connected through, the latest that takes
// the call now. One that was switched off or paused since, or leaves the
// address out, or sends its traffic out directly by now, does not send it past
// the others.
func (e *Engine) callPolicy(f decide.Flow) decide.Flow {
	ids := e.calls.policies(f.App)
	if len(ids) == 0 {
		return f
	}
	by, free := e.free(f)
	if !free {
		return f
	}
	call := f
	if len(by.Perhaps) > 0 {
		call.Unsure = &by
	}
	for _, id := range ids {
		call.As = id
		if v := e.planOr(call, false).v; v.Matched && v.Action != config.ActionDirect {
			return call
		}
	}
	return f
}

// goesOn is f as the call c that goes on. What blocks f by all that is known
// now counts, but where it goes otherwise is as when the call began. A plain
// rule that takes it by that was added since, and decides (As is 0): the
// address may have lost the name the rule is for, and by what it is called
// now the call could go out directly. false: c's policy takes no calls any
// more, and f is judged as a new flow.
func (e *Engine) goesOn(f decide.Flow, c callFlow) (decide.Flow, bool) {
	if e.planOr(f, false).v.Action == config.ActionBlock {
		return f, true
	}
	began := f
	began.Names, began.NoSteps = c.names, true
	_, free := e.free(began)
	began.NoSteps = false
	if !free {
		return began, true
	}
	if c.unsure { // it may be in the tunnel of the extension's policy
		v := e.planOr(began, false).v
		if v.Matched && strings.HasPrefix(v.Rule, "extension") {
			return began, true // it answers again
		}
		if len(v.Perhaps) > 0 {
			began.Unsure = &v
		}
	}
	began.As = c.policy
	v := e.planOr(began, false).v
	return began, v.Matched && v.Action != config.ActionDirect
}

// free reports whether f could be a call's: no policy takes it by itself,
// and it leaves the local network. The verdict says so.
func (e *Engine) free(f decide.Flow) (decide.Verdict, bool) {
	if config.LocalNetwork(f.Dst) {
		return decide.Verdict{}, false
	}
	r := e.planOr(f, false)
	return r.v, r.via == "direct" && !r.v.Matched && (r.v.PolicyName == "" || r.kept)
}

// turnPort: the ports of TURN over TCP and TLS (RFC 8656), which carries a
// call where UDP does not get through.
func turnPort(p uint16) bool { return p == 3478 || p == 5349 }

// callAs is f with the policy that this UDP flow from src goes by as a call
// (Flow.As), if it is one, and with the reverse DNS names of its address
// (withReverse). A call that goes on is known before those names count: they
// may have been found since it began, and it stays where it is, with the
// Names it began with (goesOn). callAs may read the first datagram, which in
// brings again. ended is to be called when the flow is over.
func (e *Engine) callAs(f decide.Flow, src netip.AddrPort, in net.Conn) (_ decide.Flow, _ net.Conn, ended func()) {
	// Which policies run, and so take calls, can depend on it.
	e.awaitHome(context.Background())
	k := quicFlow{sniffKey(f.App), src, netip.AddrPortFrom(f.Dst, f.Port)}
	c, on := e.calls.flow(k)
	call := on // also when its policy takes no calls any more
	if on {
		var goes decide.Flow
		if goes, on = e.goesOn(f, c); on {
			f = goes
		}
	}
	if !on {
		f = e.withReverse(f)
		as := e.callPolicy(f)
		if as.As == 0 {
			return f, in, func() {}
		}
		if !call { // one that goes on may bring sound first
			buf := udpBufPool.Get().(*[]byte)
			defer udpBufPool.Put(buf)
			var first []byte
			if first, in = firstDatagram(in, *buf); !isSTUN(first) {
				return f, in, func() {}
			}
		}
		f = as
		c = callFlow{policy: f.As, names: f.Names, unsure: f.Unsure != nil}
	}
	keep := func() { e.calls.keepFlow(k, c) }
	keep()
	return f, in, keep
}

// isSTUN reports whether a datagram is a STUN message (RFC 8489, 5).
func isSTUN(b []byte) bool {
	if len(b) < 20 || b[0]&0xc0 != 0 || binary.BigEndian.Uint32(b[4:]) != 0x2112a442 {
		return false
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	return n%4 == 0 && 20+n <= len(b)
}

// firstWait is how long the datagram a flow began with may take to be
// read. It is there when the flow is.
const firstWait = time.Second

// firstDatagram reads one datagram into buf and returns it, and the flow
// with it in front again.
func firstDatagram(c net.Conn, buf []byte) ([]byte, net.Conn) {
	c.SetReadDeadline(time.Now().Add(firstWait))
	n, err := c.Read(buf)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, c
	}
	return buf[:n], &peeked{Conn: c, first: append([]byte(nil), buf[:n]...), has: true}
}

type peeked struct {
	net.Conn
	first []byte
	has   bool
}

func (p *peeked) Read(b []byte) (int, error) {
	if p.has {
		n := copy(b, p.first)
		p.has, p.first = false, nil
		return n, nil
	}
	return p.Conn.Read(b)
}
