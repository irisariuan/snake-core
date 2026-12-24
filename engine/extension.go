package engine

import (
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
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
	// asksFor is how long extensions are asked about one connection, about
	// all the sites at its address too. The rest count as failed.
	asksFor = 250 * time.Millisecond
)

// AskExtension asks an extension about a connection (extension.Host.Connection).
// It takes no longer than the extension's limits.
type AskExtension func(name string, c extension.Connection) (extension.Verdict, error)

// said keeps the answers of extensions for a moment.
type said struct {
	mu   sync.Mutex
	ask  AskExtension
	kept map[string]*keptSays
}

type keptSays struct {
	says  ruleset.Says
	until time.Time
	done  chan struct{} // not nil: being asked, closed when says is there
}

// SetExtensions says who asks the extensions of the policies' rules; nil: they
// all count as failed.
func (e *Engine) SetExtensions(ask AskExtension) {
	e.said.mu.Lock()
	e.said.ask = ask
	e.said.mu.Unlock()
	e.ForgetExtensions()
}

// ForgetExtensions has the extensions asked anew: the code of one changed, or
// whether it may run here.
func (e *Engine) ForgetExtensions() {
	e.said.mu.Lock()
	e.said.kept = nil // also what is being asked: nobody else gets its answer
	e.said.mu.Unlock()
}

// answers asks the extensions that look needs to know about for f, one after
// the other. look decides f, or a part of it, and remembers nothing. It is
// called without e.mu, as is the script, which takes time. nil: no rule asks.
func (e *Engine) answers(f decide.Flow, look func(f decide.Flow)) *ruleset.Said {
	e.mu.RLock()
	uses, place := e.dec.UsesExtensions(), e.dec.Place(e.at)
	e.mu.RUnlock()
	if !uses {
		return nil
	}
	return askAll(f, place, look, e.said.about)
}

// Answers asks the extensions that dec needs to know about to decide f, which
// is only a look (nothing is kept).
func Answers(dec *decide.Engine, f decide.Flow, ask AskExtension) *ruleset.Said {
	if !dec.UsesExtensions() || ask == nil {
		return nil
	}
	return askAll(f, dec.Place(f.At), func(f decide.Flow) { f.Opening = false; dec.Decide(f) },
		func(name string, c extension.Connection) ruleset.Says {
			c.At(time.Now())
			return saysOf(ask(name, c))
		})
}

func saysOf(v extension.Verdict, err error) ruleset.Says {
	if err != nil {
		return ruleset.Says{Failed: true}
	}
	return ruleset.Says{Yes: v.Yes, Block: v.Block, Word: v.Word}
}

// ConnectionOf is f as an extension gets to know it now.
func (e *Engine) ConnectionOf(f decide.Flow) extension.Connection {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return connectionOf(f, e.dec.Place(e.at))
}

// ConnectionOf is f as an extension gets to know it where no routing is.
func ConnectionOf(f decide.Flow) extension.Connection { return connectionOf(f, "") }

func askAll(f decide.Flow, place string, look func(f decide.Flow), about func(string, extension.Connection) ruleset.Says) *ruleset.Said {
	f.Extensions = &ruleset.Said{}
	began := time.Now()
	for i := range asksMax {
		look(f)
		name := f.Extensions.Needs()
		if name == "" || i > 0 && time.Since(began) > asksFor {
			break
		}
		f.Extensions.Set(name, about(name, connectionOf(f, place)))
	}
	return f.Extensions
}

// connectionOf is f as an extension gets to know it. A lookup is asked about
// as the connection that most likely follows, so that both go the same way.
func connectionOf(f decide.Flow, place string) extension.Connection {
	c := extension.Connection{
		Names: f.Names, Port: int(f.Port), Protocol: f.Network, App: f.App.ID, Apps: appNames(f.App),
		Device: f.App.Device, Network: place, Lookup: f.Lookup,
	}
	if f.Dst.IsValid() {
		c.Address = f.Dst.Unmap().String()
	}
	if c.Protocol == "" {
		c.Protocol, c.Port = "tcp", 443
	}
	if c.App == "" {
		c.App = f.App.Path
	}
	return c
}

func appNames(a config.App) []string {
	var out []string
	for _, s := range slices.Concat([]string{a.ID, a.Path}, a.Owners, a.Parents) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// about is what the extension says about c, now or a moment ago.
func (s *said) about(name string, c extension.Connection) ruleset.Says {
	key := strings.Join([]string{match.ExtensionKey(name), c.Address, strconv.Itoa(c.Port), c.Protocol, c.Device, c.Network,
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
		s.kept = map[string]*keptSays{}
	}
	done := make(chan struct{})
	k = &keptSays{done: done, says: ruleset.Says{Failed: true}}
	s.kept[key] = k
	ask := s.ask
	s.mu.Unlock()
	defer func() { // whatever happens in ask
		s.mu.Lock()
		k.done, k.until = nil, time.Now().Add(saidFor)
		s.mu.Unlock()
		close(done)
	}()
	c.At(now)
	k.says = saysOf(ask(name, c))
	return k.says
}
