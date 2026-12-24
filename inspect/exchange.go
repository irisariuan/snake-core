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

// Begin starts an exchange of an app with a site on the connection conn. set may be nil (viewer
// only). Sites are asked only for encodings that take little memory to undo:
// others need too much for a phone.
func Begin(set *Set, hub *Hub, app config.App, conn uint64, host, proto string) *Exchange {
	o := inspect.Options{Hub: hub, App: app, Conn: conn, Host: host, Proto: proto}
	if set != nil {
		o.Rules = set.Rules
	}
	return inspect.Begin(o)
}
