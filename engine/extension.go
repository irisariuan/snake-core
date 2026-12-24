package engine

import (
	"errors"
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
)

// AskExtension asks an extension about a connection (extension.Host.Connection).
// It takes no longer than the extension's limits.
type AskExtension func(name string, c extension.Connection) (extension.Verdict, error)

// said keeps the answers of extensions for a moment.
type said struct {
	mu   sync.Mutex
	ask  AskExtension
	gen  uint64 // grows with forget: an answer of before is not kept
	kept map[string]keptSays
}

type keptSays struct {
	says  ruleset.Says
	until time.Time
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
	e.said.gen++
	e.said.kept = nil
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
	f.Extensions = &ruleset.Said{}
	for range asksMax {
		look(f)
		name := f.Extensions.Needs()
		if name == "" {
			break
		}
		f.Extensions.Set(name, e.said.about(name, connectionOf(f, place)))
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
	if len(c.Names) == 0 {
		c.Names = f.Reverse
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
	k, ok := s.kept[key]
	ask, gen := s.ask, s.gen
	s.mu.Unlock()
	if ok && now.Before(k.until) {
		return k.says
	}
	if ask == nil {
		return ruleset.Says{Failed: true}
	}
	c.At(now)
	v, err := ask(name, c)
	says := ruleset.Says{Yes: v.Yes, Block: v.Block, Word: v.Word}
	if err != nil {
		says = ruleset.Says{Failed: true}
		var why *extension.Error
		if errors.As(err, &why) && why.Kind == extension.Busy {
			return says // the next one may get an answer
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return says
	}
	if s.kept == nil || len(s.kept) >= saidMax {
		s.kept = map[string]keptSays{}
	}
	s.kept[key] = keptSays{says, time.Now().Add(saidFor)}
	return says
}
