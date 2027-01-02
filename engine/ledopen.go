package engine

import (
	"maps"
	"net/netip"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Connections that are open when the rules about them change keep their way
// (Engine.Set), but for two kinds. They end, and the program connects anew:
//
// When a redirect: rule comes, goes or changes: browsers keep theirs for
// minutes, and would go on showing the site the rule led to until then, or did
// not lead away from. The same after a pause, in which no rule counted.
//
// When a rule that cuts (decide.Verdict.Cuts) blocks them by now:
//
//	settings saved, pause over   Set, SetPause        ---> endLed
//	another network              SetHome, Turned      --\
//	a lookup or connection       learn, plan          ---> lookAgain ---> endBlocked
//	the time of day, the rest    daemon.WatchClock    --/
//
// Apart from both, Cut ends those that a rule names, once.
//
// The helper's own requests (DialOwn) are not here: they are over in a moment.

type openFlows struct {
	mu sync.Mutex
	m  map[*openFlow]struct{}
	// looking: endBlocked runs or is about to; more: once more after that.
	looking, more bool
	// cut are the flows of datagrams that were cut, for which they are refused a while.
	cut map[quicFlow]*cutFlow
	// cuts are what Cut is still to do, and cutting says that someone does it.
	cuts    []Cut
	cutting bool
	sweep   int // size of cut at which those that are over are dropped
}

// openFlow is an open connection, or flow of datagrams.
type openFlow struct {
	f    decide.Flow
	v    decide.Verdict // where the rule led it
	said *ruleset.Said  // by extensions, when it was opened; mu is for it
	mu   sync.Mutex
	lead netip.Addr  // where it goes, if that is not f.Dst
	into decide.Flow // as a connection to f.Into, if that is set
	at   time.Time
	// end is for a redirect: rule that leads elsewhere now; nil: who opened it sees to that.
	end func()
	// cut is as end, and the program sees that it was broken off; nil: not for
	// endBlocked and Cut. by is what blocks it, if something does.
	cut func(by decide.Verdict)
}

// leadOf is openFlow.lead of a connection to dst that goes to to.
func leadOf(dst, to netip.AddrPort) netip.Addr {
	if dst.Addr() == to.Addr() {
		return netip.Addr{}
	}
	return to.Addr()
}

// ledOpen keeps an open connection until the returned function is called. still
// is unchanged from before it was decided.
func (e *Engine) ledOpen(still func() bool, o *openFlow) (over func()) {
	o.at = time.Now()
	e.open.mu.Lock()
	if e.open.m == nil {
		e.open.m = map[*openFlow]struct{}{}
	}
	e.open.m[o] = struct{}{}
	e.open.mu.Unlock()
	if !still() { // endLed may have looked before it was there
		e.endUnled(o)
		e.endIfBlocked(o)
	}
	e.Moved() // that it is open now, or while it was dialed
	return func() {
		e.open.mu.Lock()
		delete(e.open.m, o)
		e.open.mu.Unlock()
	}
}

// all are the connections that are open now.
func (l *openFlows) all() []*openFlow {
	l.mu.Lock()
	defer l.mu.Unlock()
	open := make([]*openFlow, 0, len(l.m))
	for o := range l.m {
		open = append(open, o)
	}
	return open
}

// endLed ends the connections that the rules lead elsewhere now, or block and cut.
func (e *Engine) endLed() {
	for _, o := range e.open.all() {
		e.endUnled(o)
	}
	e.endBlocked()
}

func (e *Engine) endUnled(o *openFlow) {
	if o.end == nil {
		return
	}
	if _, paused := e.Paused(); paused {
		return // no rule leads anywhere for now: SetPause looks again
	}
	// No extension is asked again: what depends on one stays as it is.
	if v := e.planNow(o.f, false).v; v.Unanswered == "" && (!v.Leads(o.v.Redirect) || v.RedirectPort != o.v.RedirectPort) {
		o.end()
	}
}

// endBlocked ends the connections that a rule that cuts blocks now.
func (e *Engine) endBlocked() {
	if !e.Rules().Cuts() {
		return
	}
	for _, o := range e.open.all() {
		e.endIfBlocked(o)
	}
}

func (e *Engine) endIfBlocked(o *openFlow) {
	if o.cut == nil {
		return
	}
	if by, blocked := e.blocksOpen(o); blocked {
		o.cut(by)
	}
}

// blocksOpen reports whether a rule that cuts blocks the open connection. It is
// asked as one that is open: what a rule with for: decided for it before holds.
func (e *Engine) blocksOpen(o *openFlow) (by decide.Verdict, blocked bool) {
	o.mu.Lock() // first, as Asks writes to said
	defer o.mu.Unlock()
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.dec.Cuts() || e.unplaced() {
		// What asks for the network blocks while that is not known, and it may
		// turn out to be the same one: SetHome or Turned looks again.
		return by, false
	}
	blocks := func(f decide.Flow, said *ruleset.Said) bool {
		if said == nil {
			said = &ruleset.Said{}
		}
		f.Extensions, f.Sessions, f.At = said, e.sessions, e.at
		f.Extensions.Asks() // what was asked before does not count
		by = e.planLocked(f, false).v
		// What an extension would have to say that was not asked is not known:
		// it stays as it is.
		return by.Action == config.ActionBlock && by.Cuts && by.Unanswered == "" && f.Extensions.Asks() == nil && e.dec.Asks(f) == ""
	}
	f := o.f
	if blocks(f, o.said) {
		return by, true
	}
	if f.As != 0 { // a call, of which only its own policy was asked
		any := f
		any.As, any.Unsure = 0, nil
		if blocks(any, o.said) {
			return by, true
		}
	}
	if f.Into != "" && blocks(o.into, nil) { // what was said is about the other site
		return by, true
	}
	if !o.lead.IsValid() {
		return by, false
	}
	f.Lead = o.lead
	return by, blocks(f, o.said)
}

// cutGap is the least time between two looks at all open connections that new
// ones and lookups bring about.
const cutGap = 100 * time.Millisecond

// Moved says that what the rules go by besides the settings may be another now:
// the time of day, a variable, what was opened before.
func (e *Engine) Moved() {
	e.mu.RLock()
	defer e.mu.RUnlock()
	e.movedLocked()
}

func (e *Engine) movedLocked() {
	if e.dec.Cuts() {
		e.lookAgain()
	}
}

// lookAgain has endBlocked look at the open connections, on its own goroutine, at
// once or after the look that runs now. It needs no lock and takes none for long.
func (e *Engine) lookAgain() {
	l := &e.open
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.looking {
		l.more = true
		return
	}
	if len(l.m) == 0 {
		return
	}
	l.looking = true
	go func() {
		for {
			e.endBlocked()
			time.Sleep(cutGap)
			l.mu.Lock()
			if !l.more {
				l.looking = false
				l.mu.Unlock()
				return
			}
			l.more = false
			l.mu.Unlock()
		}
	}()
}

// Cut is what a rule with cut(...) asks for.
type Cut struct {
	// Policy is whose rule it is: it ends nothing of apps the policy is not for.
	Policy int
	// Device is who started the rule (config.App.Device), everyone: its
	// connections alone do not count, as when the clock started it.
	Device   string
	Everyone bool
	// By are the names of the connection that started the rule, and Addr is its
	// address, which counts if it has none; neither: no connection did. Programs
	// open several to a site at a time, so others to it that are as new go on.
	By   []string
	Addr netip.Addr
	// At is when it started: what was opened after that goes on. Zero: now.
	At time.Time
	// Fits says which sites are meant, by the names of a connection, if they are
	// known, and its address.
	Fits func(names []string, addr netip.Addr) bool
}

// cutTogether is how long after one another connections count as opened at a time.
const cutTogether = 2 * time.Second

// Cut ends open connections, once: nothing is blocked. The one that started the
// rule is not among them, as it is not open yet when its rules are asked. It
// returns how many ended. Call it without locks of this package.
func (e *Engine) Cut(c Cut) (n int) {
	dec, at := e.Rules(), c.At
	if at.IsZero() {
		at = time.Now()
	}
	for _, o := range e.open.all() {
		switch {
		case o.cut == nil, !c.Everyone && o.f.App.Device != c.Device:
		case o.at.After(at), c.startedBy(o.f) && at.Sub(o.at) < cutTogether:
		case !dec.Covers(c.Policy, o.f.App), !c.Fits(o.f.Names, o.f.Dst) && (o.f.Into == "" || !c.Fits(o.into.Names, o.into.Dst)):
		default:
			o.cut(decide.Verdict{})
			n++
		}
	}
	return n
}

// startedBy: f goes to the site whose connection started the rule.
func (c *Cut) startedBy(f decide.Flow) bool {
	if len(c.By) > 0 {
		return len(f.Names) > 0 && f.Names[0] == c.By[0]
	}
	return c.Addr.IsValid() && len(f.Names) == 0 && f.Dst == c.Addr
}

// cutSoon has Cut do what a rule asks for, on a goroutine of its own: the rule is
// asked with locks held, and a connection waits for it.
func (e *Engine) cutSoon(x ruleset.Ending) {
	l := &e.open
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) == 0 {
		return
	}
	l.cuts = append(l.cuts, Cut{Policy: x.Policy, Device: x.Device, Everyone: x.Everyone, By: x.By, Addr: x.Addr, At: time.Now(), Fits: x.Fits})
	if l.cutting {
		return
	}
	l.cutting = true
	go func() {
		for {
			l.mu.Lock()
			todo := l.cuts
			l.cuts, l.cutting = nil, len(todo) > 0
			l.mu.Unlock()
			if len(todo) == 0 {
				return
			}
			_, paused := e.Paused()
			for _, c := range todo {
				if paused && len(c.By) == 0 && !c.Addr.IsValid() {
					continue // the clock or the network started it, as if no policy existed
				}
				e.Cut(c)
			}
		}
	}()
}

// cutRefused is how long a flow of datagrams that was cut is refused. Nothing tells
// the program that it ended, and the next datagram would begin it anew: QUIC then
// goes on where it was. Until then it has given up and begins another.
const cutRefused = time.Minute

// cutFlow is a flow that was cut.
type cutFlow struct {
	until time.Time
	by    decide.Verdict // what blocks it, if something does
	said  bool           // there is a record of that
}

func (l *openFlows) refuse(k quicFlow, by decide.Verdict) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cut == nil {
		l.cut = map[quicFlow]*cutFlow{}
	}
	if len(l.cut) >= max(l.sweep, 64) {
		maps.DeleteFunc(l.cut, func(_ quicFlow, c *cutFlow) bool { return now.After(c.until) })
		l.sweep = 2 * len(l.cut)
	}
	l.cut[k] = &cutFlow{until: now.Add(cutRefused), by: by}
}

// refuses reports whether the flow is refused, and by what, where that is to be
// recorded: once.
func (l *openFlows) refuses(k quicFlow) (by *decide.Verdict, refused bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.cut[k]
	if c == nil || time.Now().After(c.until) {
		return nil, false
	}
	if c.said || c.by.Action != config.ActionBlock {
		return nil, true
	}
	c.said = true
	return &c.by, true
}

// letGo ends that flows are refused that a rule blocked, as other rules count: those
// that block one say so again. What Cut ended stays so, as nothing else says it.
func (l *openFlows) letGo() {
	l.mu.Lock()
	defer l.mu.Unlock()
	maps.DeleteFunc(l.cut, func(_ quicFlow, c *cutFlow) bool { return c.by.Action == config.ActionBlock })
}
