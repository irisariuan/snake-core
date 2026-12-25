package engine

import (
	"sync"

	"github.com/irisariuan/snake-core/shared/decide"
)

// Connections that are open when a redirect: rule comes, goes or changes:
// browsers keep theirs for minutes, and would go on showing the site the rule
// led to until then, or did not lead away from. They end, and the program
// connects anew. The same after a pause, in which no rule counted. All others
// keep their way (Engine.Set).

type openFlows struct {
	mu sync.Mutex
	m  map[*openFlow]struct{}
}

// openFlow is an open connection, or flow of datagrams.
type openFlow struct {
	f   decide.Flow
	to  string // where the rule led it, "" for none
	end func()
}

// ledOpen keeps an open connection until the returned function is called. by
// is the rules (Rules) from before it was decided.
func (e *Engine) ledOpen(by *decide.Engine, f decide.Flow, to string, end func()) (over func()) {
	o := &openFlow{f: f, to: to, end: end}
	e.open.mu.Lock()
	if e.open.m == nil {
		e.open.m = map[*openFlow]struct{}{}
	}
	e.open.m[o] = struct{}{}
	e.open.mu.Unlock()
	if e.Rules() != by { // endLed may have looked before it was there
		e.endUnled(o)
	}
	return func() {
		e.open.mu.Lock()
		delete(e.open.m, o)
		e.open.mu.Unlock()
	}
}

// endLed ends the connections that the rules lead elsewhere now.
func (e *Engine) endLed() {
	e.open.mu.Lock()
	open := make([]*openFlow, 0, len(e.open.m))
	for o := range e.open.m {
		open = append(open, o)
	}
	e.open.mu.Unlock()
	for _, o := range open {
		e.endUnled(o)
	}
}

func (e *Engine) endUnled(o *openFlow) {
	if _, paused := e.Paused(); paused {
		return // no rule leads anywhere for now: SetPause looks again
	}
	// No extension is asked again: what depends on one stays as it is.
	if v := e.planNow(o.f, false).v; v.Unanswered == "" && v.Redirect != o.to {
		o.end()
	}
}
