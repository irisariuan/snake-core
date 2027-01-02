package engine

import (
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// AskExtension asks an extension about a connection (extension.Host.Connection).
// It takes no longer than the extension's limits.
type AskExtension = ask.Extension

// AskNow asks extensions and their functions each time (Answers).
type AskNow = ask.Now

// SetExtensions says who asks the extensions of the policies' rules; nil: they
// all count as failed.
func (e *Engine) SetExtensions(ask AskExtension) { e.said.Set(ask) }

// SetFunctions says who asks the functions that extensions declare for the rules
// (extension.Host.Call); nil: none has an answer.
func (e *Engine) SetFunctions(ask ask.Function) { e.said.SetFunctions(ask) }

// ForgetExtensions has the extensions asked anew: the code of one changed, or
// whether it may run here.
func (e *Engine) ForgetExtensions() { e.said.Forget() }

// answers asks the extensions that look needs to know about for f, one after
// the other. look decides f, or a part of it, and remembers nothing. It is
// called without e.mu, as is the script, which takes time. nil: no rule asks.
//
// What an extension asks a site for itself is told to none: it would ask again
// for each. They count as failed then.
func (e *Engine) answers(f decide.Flow, look func(f decide.Flow)) *ruleset.Said {
	return e.ask(f, look, func(name string, all []extension.Start) { e.Started(f, name, all) })
}

// looks is answers for an f that nobody opens now, as one to another site at the
// same address: no trigger starts.
func (e *Engine) looks(f decide.Flow, look func(f decide.Flow)) *ruleset.Said {
	return e.ask(f, look, nil)
}

func (e *Engine) ask(f decide.Flow, look func(f decide.Flow), started func(string, []extension.Start)) *ruleset.Said {
	if isErrand(f.App) {
		return nil
	}
	e.mu.RLock()
	uses, place := e.dec.UsesExtensions(), e.dec.Place(e.at)
	e.mu.RUnlock()
	if !uses {
		return nil
	}
	return askAll(f, place, look, &e.said, started)
}

// Started tells the rules that an extension started triggers while it looked at the
// traffic of f. It is called without e.mu.
func (e *Engine) Started(f decide.Flow, name string, all []extension.Start) {
	e.mu.RLock()
	dec := e.dec
	f.At, f.Unplaced, f.Sessions = e.at, e.unplaced(), e.sessions
	e.mu.RUnlock()
	dec.Started(f, name, all)
	e.Moved()
}

// Told is what a function of an extension answers about a connection whose content
// Snake reads (config.MITM). It is called without e.mu.
func (e *Engine) Told(f decide.Flow, q *hiss.Call) ruleset.Told {
	if isErrand(f.App) {
		return ruleset.Told{Failed: true}
	}
	return e.said.Told(q, e.ConnectionOf(f))
}

// Answers asks the extensions that dec needs to know about to decide f, which
// is only a look (nothing is kept).
func Answers(dec *decide.Engine, f decide.Flow, who AskNow) *ruleset.Said {
	if !dec.UsesExtensions() || who.Extension == nil {
		return nil
	}
	return askAll(f, dec.Place(f.At), func(f decide.Flow) { f.Opening = false; dec.Decide(f) },
		who, nil)
}

// ConnectionOf is f as an extension gets to know it now.
func (e *Engine) ConnectionOf(f decide.Flow) extension.Connection {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return connectionOf(f, e.dec.Place(e.at))
}

// ConnectionOf is f as an extension gets to know it where no routing is.
func ConnectionOf(f decide.Flow) extension.Connection { return connectionOf(f, "") }

func askAll(f decide.Flow, place string, look func(f decide.Flow), who ask.Asker, started func(string, []extension.Start)) *ruleset.Said {
	return ask.All(func(said *ruleset.Said) {
		f := f
		f.Extensions = said
		look(f)
	}, func() extension.Connection { return connectionOf(f, place) }, who, started)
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
