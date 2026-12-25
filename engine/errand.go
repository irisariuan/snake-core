package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension/reach"
)

// errandID stands before the name of an extension in the App.ID of its own
// requests. No program has a colon there.
const errandID = "extension:"

// isErrand says whether app is an extension that asks a site for something.
func isErrand(app config.App) bool { return strings.HasPrefix(app.ID, errandID) }

// public can be another one in tests.
var public = reach.Public

// Errand opens a connection to a site for an extension (reach.Dial). It goes
// the way of one that a program opens now, with its tunnels and kill switches,
// and is listed under the extension's name. It reaches the internet only: an
// extension that asks for a site by name must not come out at home.
func (e *Engine) Errand(ctx context.Context, extension, site string) (net.Conn, error) {
	c, led, err := e.dialTo(ctx, config.App{ID: errandID + extension}, site, 443, func(a netip.Addr) error {
		n, ok := e.plat.(interface{ OnNetwork(netip.Addr) bool })
		if !public(a) || ok && n.OnNetwork(a) {
			return errors.New("this site is on your own network, where extensions cannot go")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if led.To != "" {
		// Where to is not known here, and can be at home.
		c.Close()
		return nil, errors.New("a redirect rule leads this site elsewhere")
	}
	return c, nil
}
