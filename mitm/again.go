package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/inspect"
	"github.com/irisariuan/snake-core/shared/mitm"
)

// site opens connections to a site that is one of those to intercept, or that
// a person sends a request to. ask and dial go the way of the app. hide: the
// name is hidden where the site can do that, whatever the settings are.
func (m *Proxy) site(app config.App, name string, alpn []string, ask Ask, dial func(context.Context) (net.Conn, error), hide bool) mitm.Site {
	c := m.cfg.Load()
	return mitm.Site{Name: name, ALPN: alpn, Roots: m.Roots, Dial: dial, ECHOnly: c == nil || c.ECHOnly,
		Lookup: func(ctx context.Context) []byte {
			if c := m.cfg.Load(); c != nil && c.ECHAsSent && !c.ECHOnly && !hide && !m.Bare(app, name) {
				return nil // no upgrade, as in Intercept
			}
			return m.echOf(ctx, ask, name)
		},
		Told: func(cfg []byte, ttl time.Duration) {
			m.ech.Put(name, cfg, ttl, m.clock())
			m.told.Put(name, cfg, ttl, m.clock())
		}}
}

// errOffNow: nothing of a request is kept while interception is off.
var errOffNow = errors.New("HTTPS interception is off")

// Way is how an app's connections go, for a request that a person sends in
// its name.
type Way interface {
	// Dial connects to a site the way a connection of app goes. An error says
	// why the policies do not let it.
	Dial(ctx context.Context, app config.App, name string, port uint16) (net.Conn, Led, error)
	// Asker is Request.Ask.
	Asker(app config.App, name string) Ask
}

// Led is where a redirect: rule led a connection: Request.Policy, To and
// AskTo.
type Led struct {
	Policy int
	To     string
	Ask    Ask
}

// Send sends a request in the name of the app that made the one it was edited
// from (inspect.Hub.Send). The connection is checked, and the site's name
// hidden, as for those intercepted.
func (m *Proxy) Send(d inspect.Draft, way Way) (id uint64, err error) {
	conf := m.cfg.Load()
	if conf == nil || !conf.On {
		return 0, errOffNow
	}
	from, err := m.Hub.Origin(d)
	if err != nil {
		return 0, err
	}
	app, _ := from.App.(config.App)
	return m.Hub.Send(d, inspect.Options{App: app}, func(req *http.Request) (*http.Response, error) {
		name, port := req.URL.Hostname(), uint16(443)
		if p := req.URL.Port(); p != "" {
			n, err := net.LookupPort("tcp", p)
			if err != nil {
				return nil, err
			}
			port = uint16(n)
		}
		ctx, cancel := context.WithTimeout(req.Context(), 3*handshakeTimeout)
		defer cancel()
		raw, led, err := way.Dial(ctx, app, name, port)
		if err != nil {
			return nil, err
		}
		dial := func(ctx context.Context) (net.Conn, error) {
			if c := raw; c != nil {
				raw = nil
				return c, nil
			}
			c, _, err := way.Dial(ctx, app, name, port)
			return c, err
		}
		defer func() {
			if raw != nil {
				_ = raw.Close()
			}
		}()
		// As in Intercept and connect.
		names, ledAs := []string{name}, Request{Name: name, To: led.To}
		if led.To != "" && led.To != name && port == 443 && conf.policies[led.Policy].sites.Covers(name) {
			if names = append(names, led.To); m.isLed(ledAs, nil) {
				slices.Reverse(names)
			}
		}
		hide := m.Bare(app, name)
		for i, n := range names {
			as, ask, one, done := "", way.Asker(app, name), ctx, context.CancelFunc(func() {})
			if n != name {
				as, ask = n, led.Ask
			} else if i < len(names)-1 {
				one, done = context.WithTimeout(ctx, firstTimeout)
			}
			s := m.site(app, n, []string{"h2", "http/1.1"}, ask, dial, hide)
			addr := net.ParseIP(n) != nil // TLS names none, so there is nothing to hide
			if s.ECHOnly = s.ECHOnly && !addr; addr || port != 443 {
				// What is known of a site is of its port 443.
				s.Lookup = func(context.Context) []byte { return nil }
			}
			var c *tls.Conn
			c, err = s.Open(one)
			done()
			if err != nil {
				continue
			}
			if len(names) > 1 {
				yes := as != ""
				m.isLed(ledAs, &yes)
			}
			return mitm.OnceAs(c, name, as).RoundTrip(req)
		}
		return nil, err
	})
}
