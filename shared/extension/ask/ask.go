// Package ask asks extensions about a connection for whoever decides it by
// the rules of policies: the client core, and the router (snake).
package ask

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/ruleset"
)

const (
	// saidFor is how long the answer of an extension about a connection
	// counts. A connection is planned several times on its way in (its names,
	// a redirect, a call), and all of those have to go by one answer.
	saidFor = 2 * time.Second
	saidMax = 1024
	// asksMax is how many extensions are asked about one connection. The rest
	// count as failed.
	asksMax = 16
	// Time is how long extensions are asked about one connection, about
	// all the sites at its address too. The rest count as failed.
	Time = 250 * time.Millisecond
)

// Extension asks an extension about a connection (extension.Host.Connection).
// It takes no longer than the extension's limits.
type Extension func(name string, c extension.Connection) (extension.Verdict, error)

// Says asks once, now; nil: it failed.
func (ask Extension) Says(name string, c extension.Connection) ruleset.Says {
	if ask == nil {
		return ruleset.Says{Failed: true}
	}
	c.At(time.Now())
	v, err := ask(name, c)
	if err != nil {
		return ruleset.Says{Failed: true}
	}
	return ruleset.Says{Yes: v.Yes, Block: v.Block, Word: v.Word}
}

// All asks the extensions that look needs to know about, one after the other.
// look decides the connection by what is said so far, or a part of it, and
// remembers nothing. about is Extension.Says or Kept.Says.
func All(look func(*ruleset.Said), of func() extension.Connection, about func(string, extension.Connection) ruleset.Says) *ruleset.Said {
	said := &ruleset.Said{}
	began := time.Now()
	for i := range asksMax {
		look(said)
		name := said.Needs()
		if name == "" || i > 0 && time.Since(began) > Time {
			break
		}
		said.Set(name, about(name, of()))
	}
	return said
}

// Kept keeps the answers of extensions for a moment. The zero Kept has nobody
// to ask: all count as failed.
type Kept struct {
	mu   sync.Mutex
	ask  Extension
	kept map[string]*says
}

type says struct {
	says  ruleset.Says
	until time.Time
	done  chan struct{} // not nil: being asked, closed when says is there
}

// Set says who asks the extensions; nil: they all count as failed.
func (s *Kept) Set(ask Extension) {
	s.mu.Lock()
	s.ask = ask
	s.mu.Unlock()
	s.Forget()
}

// Forget has the extensions asked anew: the code of one changed, or whether it
// may run here.
func (s *Kept) Forget() {
	s.mu.Lock()
	s.kept = nil // also what is being asked: nobody else gets its answer
	s.mu.Unlock()
}

// Says is what the extension says about c, now or a moment ago.
func (s *Kept) Says(name string, c extension.Connection) ruleset.Says {
	key := strings.Join([]string{match.ExtensionKey(name), c.App, c.Address, strconv.Itoa(c.Port), c.Protocol, c.Device, c.Network,
		strconv.FormatBool(c.Lookup), strings.Join(c.Names, "\n"), strings.Join(c.Apps, "\n")}, "\x00")
	now := time.Now()
	s.mu.Lock()
	if s.ask == nil {
		s.mu.Unlock()
		return ruleset.Says{Failed: true}
	}
	k := s.kept[key]
	if k != nil && (k.done != nil || now.Before(k.until)) {
		done := k.done
		s.mu.Unlock()
		if done != nil {
			<-done // no longer than the one who asks
		}
		return k.says
	}
	if s.kept == nil || len(s.kept) >= saidMax {
		s.kept = map[string]*says{}
	}
	done := make(chan struct{})
	k = &says{done: done, says: ruleset.Says{Failed: true}}
	s.kept[key] = k
	ask := s.ask
	s.mu.Unlock()
	defer func() { // whatever happens in ask
		s.mu.Lock()
		k.done, k.until = nil, time.Now().Add(saidFor)
		s.mu.Unlock()
		close(done)
	}()
	k.says = ask.Says(name, c)
	return k.says
}
