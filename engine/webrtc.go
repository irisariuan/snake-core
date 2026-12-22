package engine

import (
	"encoding/binary"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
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
// others. What a policy of its own covers stays there.

// callWindow is how long after an app's last connection to a policy's
// sites its calls still go that policy's way: the router's session_timeout.
const callWindow = 2 * time.Minute

// callAppsMax bounds the apps remembered; those of the past go first.
const callAppsMax = 256

// calls is which policy carries the calls of an app. The zero value is
// ready.
type calls struct {
	mu   sync.Mutex
	apps map[string]map[int]*callPolicy
	seq  uint64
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

// policy is the policy app connected through last, or 0.
func (c *calls) policy(app config.App) int {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	id, seq := 0, uint64(0)
	for i, p := range c.apps[callApp(app)] {
		if p.active(now) && p.seq > seq {
			id, seq = i, p.seq
		}
	}
	return id
}

// callPolicy is the policy that carries the flow f of an app if it is one
// of a call, or 0: no policy takes f by itself, and it leaves the local
// network.
func (e *Engine) callPolicy(f decide.Flow) int {
	id := e.calls.policy(f.App)
	if id == 0 || config.LocalNetwork(f.Dst) {
		return 0
	}
	if r := e.planOr(f, false); r.via != "direct" || r.v.Matched || r.v.PolicyName != "" {
		return 0
	}
	return id
}

// turnPort: the ports of TURN over TCP and TLS (RFC 8656), which carries a
// call where UDP does not get through.
func turnPort(p uint16) bool { return p == 3478 || p == 5349 }

// callAs decides which policy an UDP flow goes by as a call: 0 when it is
// none. It reads the first datagram, which in brings again.
func (e *Engine) callAs(f decide.Flow, in net.Conn) (int, net.Conn) {
	id := e.callPolicy(f)
	if id == 0 {
		return 0, in
	}
	buf := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(buf)
	first, in := firstDatagram(in, *buf)
	if !isSTUN(first) {
		return 0, in
	}
	return id, in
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
