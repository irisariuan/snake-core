package inspect

import (
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/inspect"
)

// The viewer's parts, which the router uses too.
type (
	Hub      = inspect.Hub
	Event    = inspect.Event
	Exchange = inspect.Exchange
	Live     = inspect.Live
	Options  = inspect.Options
	// Extensions asks the extensions of the settings.
	Extensions = inspect.Extensions
)

// ErrBlocked ends a message a rule blocked.
var ErrBlocked = content.ErrBlocked

// Begin starts an exchange of an app with a site on the connection conn. rules
// gives those of now, and may give nil (viewer only); more changes what is said
// and done otherwise (nil: nothing). Sites are asked only for encodings that
// take little memory to undo: others need too much for a phone. A program with
// room for them says so in more.
func Begin(rules func() *Set, hub *Hub, app config.App, conn uint64, host, proto string, more func(*Options)) *Exchange {
	now := func() []*content.Rule {
		if set := rules(); set != nil {
			return set.Rules
		}
		return nil
	}
	o := inspect.Options{Hub: hub, App: app, Conn: conn, Host: host, Proto: proto, Rules: now(), Now: now}
	if more != nil {
		more(&o)
	}
	return inspect.Begin(o)
}
