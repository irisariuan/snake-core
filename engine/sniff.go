package engine

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/shared/sni"
)

// Sites by server name (config.Config.SniffSNI): a program that asks an
// encrypted DNS server of its own connects to addresses with no name
// known here. Its connection says the name itself, in its first bytes,
// unless it hides it (ECH): then this is the name of the company that
// carries the site.
//
// It is only what the program says. An address that was looked up here
// keeps the name of its lookup.
//
// A TCP connection is answered before that name is known, so it cannot be
// refused any more when it turns out to lead nowhere. Programs try IPv6
// and IPv4 side by side and keep the one that is answered first: that must
// not be an IPv6 address that is then closed every time. So those that
// were are remembered and refused for a while, unanswered, and the program
// takes IPv4.

const (
	// quicNameLife is how long the name of a QUIC connection is kept after
	// its flow ended here. The program can go on with it: the flow ends
	// with its tunnel, or when nothing was sent for a while.
	quicNameLife = 10 * time.Minute
	// quicNamesMax bounds them.
	quicNamesMax = 4096
	// turnedAwayLife is how long an IPv6 address a policy turned away is
	// refused; noIPv6Life the same for one that did not answer, and for all
	// of them where IPv6 does not work.
	turnedAwayLife = 10 * time.Minute
	noIPv6Life     = time.Minute
	turnedAwayMax  = 1024
)

// sniffed is what is remembered of such connections. The zero value is
// ready.
type sniffed struct {
	mu   sync.Mutex
	quic map[quicFlow]quicName
	away map[appAddr]refusal
	// noIPv6 is how a connection failed because IPv6 does not work here.
	noIPv6 refusal
}

// quicFlow is a QUIC connection (or a flow of a call, webrtc.go) by its two
// ends. With no src, it is the
// latest one of a program to dst: a program may change its own port while
// it is connected.
type quicFlow struct {
	app string
	src netip.AddrPort
	dst netip.AddrPort
}

type quicName struct {
	name  string
	until time.Time
}

type appAddr struct {
	app  string
	addr netip.Addr
}

type refusal struct {
	rec   Record
	until time.Time
}

func sniffKey(a config.App) string { return a.Device + "\x00" + a.ID + "\x00" + a.Path }

// keepQUIC remembers the name of a QUIC connection.
func (s *sniffed) keepQUIC(app config.App, src, dst netip.AddrPort, name string) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.quic) >= quicNamesMax {
		for k, n := range s.quic {
			if now.After(n.until) {
				delete(s.quic, k)
			}
		}
		for k := range s.quic {
			if len(s.quic) < quicNamesMax*3/4 {
				break
			}
			delete(s.quic, k)
		}
	}
	if s.quic == nil {
		s.quic = map[quicFlow]quicName{}
	}
	n := quicName{name, now.Add(quicNameLife)}
	s.quic[quicFlow{sniffKey(app), src, dst}] = n
	s.quic[quicFlow{app: sniffKey(app), dst: dst}] = n
}

// quicName is the name of a connection that goes on in a new flow, or "".
// exact: only of one from src.
func (s *sniffed) quicName(app config.App, src, dst netip.AddrPort, exact bool) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range []quicFlow{{sniffKey(app), src, dst}, {app: sniffKey(app), dst: dst}} {
		if n, ok := s.quic[k]; ok && time.Now().Before(n.until) {
			return n.name
		}
		if exact {
			break
		}
	}
	return ""
}

// failed remembers a connection that was answered and then led nowhere,
// though IPv4 may lead there: not one of a site that is blocked, whose
// address others can share. err: how opening it failed, nil when its
// policy refuses IPv6.
func (s *sniffed) failed(app config.App, dst netip.Addr, rec Record, err error) {
	if dst.Unmap().Is4() {
		return
	}
	life := turnedAwayLife
	if err != nil {
		life = noIPv6Life
	}
	// The next one may be for another site at this address.
	rec.Name = ""
	if rec.Verdict.Rule != decide.RuleIPv6 {
		rec.Verdict.Rule = ""
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.Via == "direct" && isNoRoute(err) {
		s.noIPv6 = refusal{rec, now.Add(noIPv6Life)}
	}
	if len(s.away) >= turnedAwayMax {
		clear(s.away)
	}
	if s.away == nil {
		s.away = map[appAddr]refusal{}
	}
	s.away[appAddr{sniffKey(app), dst}] = refusal{rec, now.Add(life)}
}

// refused is the record of a connection to be refused unanswered.
// direct: it would go out directly by its address.
func (s *sniffed) refused(app config.App, dst netip.AddrPort, direct bool) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	r, ok := s.away[appAddr{sniffKey(app), dst.Addr()}]
	if !ok || now.After(r.until) {
		if r = s.noIPv6; !direct || now.After(r.until) {
			return Record{}, false
		}
		// Of the other connection only the reason holds.
		r.rec = Record{Network: "tcp", Verdict: decide.Verdict{Action: config.ActionDirect}, Via: "direct", Error: r.rec.Error}
	}
	r.rec.Time, r.rec.App, r.rec.Dst = now, app, dst.String()
	return r.rec, true
}

// lacksIPv6 reports whether connections that would go out directly are
// refused, for want of IPv6 here.
func (s *sniffed) lacksIPv6() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.noIPv6.until)
}

// forgetRefusals: the policies, tunnels or network changed.
func (s *sniffed) forgetRefusals() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.away, s.noIPv6 = nil, refusal{}
}

// isNoRoute reports whether a connection failed for want of a way there,
// as all to IPv6 addresses do on a network without it.
func isNoRoute(err error) bool {
	for _, e := range append([]error{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL}, platformNoRouteErrs...) {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// sniffs reports whether a connection is to be read before it is decided.
// shared (see namesFor): whatever the setting says, or a site without a
// policy would take the way of another one at its address.
func (e *Engine) sniffs(chain []string, shared bool, dst netip.AddrPort) bool {
	if shared {
		return dst.Port() == 443
	}
	if len(chain) > 0 || dst.Port() != 443 {
		return false
	}
	e.mu.RLock()
	on := e.dec.SniffSNI() && (e.pause.KeepKill || !e.pause.Active(time.Now()))
	e.mu.RUnlock()
	if !on {
		return false
	}
	l, ok := e.plat.(interface{ OnLink(netip.Addr) bool })
	return !ok || !l.OnLink(dst.Addr())
}

// sniffTCP answers a connection and reads its name. shared are the names of a
// shared address (saidNames), or nil. ok is false when it was refused
// instead, or is gone.
func (e *Engine) sniffTCP(app config.App, shared []string, dst netip.AddrPort, accept func() (net.Conn, error), reject func()) (chain []string, in net.Conn, ok bool) {
	if !dst.Addr().Unmap().Is4() {
		f := decide.Flow{App: app, Dst: dst.Addr(), Network: "tcp", Port: dst.Port(), Reverse: e.ReverseNames(dst.Addr())}
		if e.sniffed.lacksIPv6() && shared == nil {
			f = e.withReverse(f) // its name may put it into a tunnel
		}
		r := e.planOr(f, false)
		rec, no := e.sniffed.refused(app, dst, r.via == "direct" && shared == nil)
		// One that pretends is to be answered, and what refuses the address
		// says nothing about the sites known to share it.
		if r.via == "block" && !r.v.Pretend && shared == nil {
			rec, no = Record{Time: time.Now(), Network: "tcp", App: app, Dst: dst.String(), Verdict: r.v, Via: r.via}, true
		}
		if no {
			reject()
			e.record(rec)
			return nil, nil, false
		}
	}
	in, err := accept()
	if err != nil {
		rec := Record{Time: time.Now(), Network: "tcp", App: app, Dst: dst.String(), Verdict: decide.Verdict{Action: config.ActionDirect}, Via: "direct"}
		if errors.Is(err, capture.ErrAbandoned) {
			rec.Abandoned = true
			e.recordAbandoned(rec)
		} else {
			rec.Error = err.Error()
			e.record(rec)
		}
		return nil, nil, false
	}
	name, in := sni.TCP(in)
	return e.saidNames(app, shared, dst.Addr(), name), in, true
}

// sniffUDP reads the name of a flow of datagrams. ended is to be called
// when the flow is over. shared: as for sniffTCP.
func (e *Engine) sniffUDP(app config.App, shared []string, src, dst netip.AddrPort, in net.Conn) (chain []string, _ net.Conn, ended func()) {
	buf := udpBufPool.Get().(*[]byte)
	name, begins, in := sni.UDP(in, *buf)
	udpBufPool.Put(buf)
	if !begins {
		// Not QUIC, or a QUIC connection that began in an earlier flow: by
		// its address alone it could leave its tunnel midway.
		// The program's latest one may be for another site that shares it.
		name = e.sniffed.quicName(app, src, dst, shared != nil)
	}
	if name == "" {
		return shared, in, func() {}
	}
	keep := func() { e.sniffed.keepQUIC(app, src, dst, name) }
	keep()
	return e.saidNames(app, shared, dst.Addr(), name), in, keep
}

// saidNames is the names of a connection to addr that says it is for name (""
// when it says none). At an address that sites share (shared are the names
// namesFor gave for it) what it says only chooses among those looked up: any
// other name may be that of the company that carries the site (ECH).
func (e *Engine) saidNames(app config.App, shared []string, addr netip.Addr, name string) []string {
	switch {
	case name == "":
		return shared
	case shared == nil:
		return e.namedBy(app, name)
	}
	if c := e.askedNames(app, addr, name); c != nil {
		return c
	}
	return shared
}

// namedBy is the names of a connection that says it is for name: with what
// the name is known to be an alias of, as for a lookup.
func (e *Engine) namedBy(app config.App, name string) []string {
	if a := e.aliasOf(app, name); len(a.chain) > 0 {
		return a.chain
	}
	return []string{name}
}
