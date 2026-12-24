package inspect

import (
	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/inspect"
)

// The viewer's parts, which the router uses too.
type (
	Hub      = inspect.Hub
	Event    = inspect.Event
	Exchange = inspect.Exchange
	Live     = inspect.Live
)

// ErrBlocked ends a message a rule blocked.
var ErrBlocked = content.ErrBlocked

// Begin starts an exchange of an app with a site on the connection conn. rules gives those of now,
// and may give nil (viewer only). Sites are asked only for encodings that take little memory to undo:
// others need too much for a phone.
func Begin(rules func() *Set, hub *Hub, app config.App, conn uint64, host, proto string) *Exchange {
	now := func() []*content.Rule {
		if set := rules(); set != nil {
			return set.Rules
		}
		return nil
	}
	o := inspect.Options{Hub: hub, App: app, Conn: conn, Host: host, Proto: proto, Rules: now(), Now: now}
	return inspect.Begin(o)
}
