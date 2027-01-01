// Package ask asks extensions about a connection for whoever decides it by
// the rules of policies: the client core, and the router (snake).
package ask

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
)

const (
	// saidFor is how long the answer of an extension about a connection
	// counts. A connection is planned several times on its way in (its names,
	// a redirect, a call), and all of those have to go by one answer.
	saidFor = 2 * time.Second
	saidMax = 1024
	// asksMax is how many extensions are asked about one connection, besides the
	// questions to functions (ruleset.MaxAsks). The rest count as failed.
	asksMax = 16
	// Time is how long extensions are asked about one connection, about
	// all the sites at its address too. The rest count as failed.
	Time = ruleset.MaxAsking
)

// Extension asks an extension about a connection (extension.Host.Connection).
// It takes no longer than the extension's limits.
type Extension func(name string, c extension.Connection) (extension.Verdict, error)

// Says asks once, now; nil: it failed. starts are the triggers that it started.
func (ask Extension) Says(name string, c extension.Connection) (says ruleset.Says, starts []extension.Start) {
	if ask == nil {
		return ruleset.Says{Failed: true}, nil
	}
	c.At(time.Now())
	v, err := ask(name, c)
	if err != nil {
		return ruleset.Says{Failed: true}, nil
	}
	return ruleset.Says{Yes: v.Yes, Block: v.Block, Word: v.Word}, v.Starts
}

// Function asks a function that an extension declares for the rules
// (extension.Host.Call).
type Function func(name, function string, c extension.Connection, args []extension.Given) (extension.Called, error)

// Told asks once, now; nil: there is no answer.
func (ask Function) Told(q *hiss.Call, c extension.Connection) ruleset.Told {
	if ask == nil {
		return ruleset.Told{Failed: true}
	}
	c.At(time.Now())
	args := make([]extension.Given, len(q.Given))
	for i, v := range q.Given {
		args[i] = v
	}
	v, err := ask(q.Extension, q.Function, c, args)
	return ruleset.Told{Value: v.Value, Failed: err != nil, Watches: v.Watched}
}

// Names are what the extensions of the settings add to the rules, for
// ruleset.CompileHissWith and interception.CompileWith. What is wrong in the code of
// one is told where that is saved.
func Names(all []config.Extension) hiss.Extensions {
	return func(name string) ([]*hiss.Declared, bool) {
		for _, x := range all {
			if match.ExtensionKey(x.Name) == match.ExtensionKey(name) {
				out, _ := extension.Declares(x.Code)
				return out, true
			}
		}
		return nil, false
	}
}

// Asker asks extensions: Kept, which keeps what they said for a moment, or Now.
type Asker interface {
	// Says is what an extension says about a connection. starts are the triggers that
	// it started, if take is set: each goes to one who takes it.
	Says(name string, c extension.Connection, take bool) (says ruleset.Says, starts []extension.Start)
	// Told is what a function of one answers.
	Told(q *hiss.Call, c extension.Connection) ruleset.Told
}

// Now asks each time. Without Extension or Function that has no answer.
type Now struct {
	Extension
	Function
}

// Says is Extension.Says.
func (n Now) Says(name string, c extension.Connection, take bool) (says ruleset.Says, starts []extension.Start) {
	if says, starts = n.Extension.Says(name, c); !take {
		starts = nil
	}
	return says, starts
}

// All asks the extensions that look needs to know about, one after the other.
// look decides the connection by what is said so far, or a part of it, and
// remembers nothing. started is told of the triggers that were started: what they set
// counts for the next look. It is nil if there is no such connection, as in a look at
// what would become of one.
func All(look func(*ruleset.Said), of func() extension.Connection, who Asker, started func(name string, all []extension.Start)) *ruleset.Said {
	said := &ruleset.Said{}
	began := time.Now()
	names := 0
	for first := true; ; first = false {
		look(said)
		name, q := said.Needs(), said.Asks()
		switch {
		case name == "" && q == nil:
			return said
		case !first && time.Since(began) > Time || name != "" && names == asksMax:
			said.Full()
			return said
		case name != "":
			names++
			says, starts := who.Says(name, of(), started != nil)
			said.Set(name, says)
			if len(starts) > 0 {
				started(name, starts)
			}
		default: // Said ends it after ruleset.MaxAsks
			said.Tell(q, who.Told(q, of()))
		}
	}
}

// Kept keeps the answers of extensions for a moment. The zero Kept has nobody
// to ask: all count as failed.
type Kept struct {
	mu   sync.Mutex
	ask  Now
	kept map[string]*answer
}

type answer struct {
	says ruleset.Says // of an extension
	told ruleset.Told // of a function
	// starts are the triggers that nobody has taken yet.
	starts []extension.Start
	until  time.Time
	done   chan struct{} // not nil: being asked, closed when says is there
}

// Set says who asks the extensions; nil: they all count as failed.
func (s *Kept) Set(ask Extension) {
	s.mu.Lock()
	s.ask.Extension = ask
	s.mu.Unlock()
	s.Forget()
}

// SetFunctions says who asks the functions of extensions; nil: none has an answer.
func (s *Kept) SetFunctions(ask Function) {
	s.mu.Lock()
	s.ask.Function = ask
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

// Says is what the extension says about c, now or a moment ago. The triggers of a look
// wait that long for the connection itself.
func (s *Kept) Says(name string, c extension.Connection, take bool) (says ruleset.Says, starts []extension.Start) {
	k := s.of("extension "+match.ExtensionKey(name), c, func(k *answer, ask Now) { k.says, k.starts = ask.Extension.Says(name, c) })
	if take {
		s.mu.Lock()
		starts, k.starts = k.starts, nil
		s.mu.Unlock()
	}
	return k.says, starts
}

// Told is what the function answers about c, now or a moment ago.
func (s *Kept) Told(q *hiss.Call, c extension.Connection) ruleset.Told {
	return s.of("function "+q.Key(), c, func(k *answer, ask Now) { k.told = ask.Function.Told(q, c) }).told
}

// of is what is kept for a question about c, which get asks if nothing is.
func (s *Kept) of(question string, c extension.Connection, get func(k *answer, ask Now)) *answer {
	key := strings.Join([]string{question, c.App, c.Address, strconv.Itoa(c.Port), c.Protocol, c.Device, c.Network,
		strconv.FormatBool(c.Lookup), strings.Join(c.Names, "\n"), strings.Join(c.Apps, "\n")}, "\x00")
	now := time.Now()
	s.mu.Lock()
	k := s.kept[key]
	if k != nil && (k.done != nil || now.Before(k.until)) {
		done := k.done
		s.mu.Unlock()
		if done != nil {
			<-done // no longer than the one who asks
		}
		return k
	}
	if s.kept == nil || len(s.kept) >= saidMax {
		s.kept = map[string]*answer{}
	}
	done := make(chan struct{})
	k = &answer{done: done, says: ruleset.Says{Failed: true}, told: ruleset.Told{Failed: true}}
	s.kept[key] = k
	ask := s.ask
	s.mu.Unlock()
	defer func() { // whatever happens in ask
		s.mu.Lock()
		k.done, k.until = nil, time.Now().Add(saidFor)
		s.mu.Unlock()
		close(done)
	}()
	get(k, ask)
	return k
}
