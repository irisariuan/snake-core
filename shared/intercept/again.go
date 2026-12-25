package intercept

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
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

// hiddenSite is site for one whose name the app hid itself, with the site's
// own ECHConfigList: it is asked with that, never in clear, and nobody else is
// asked about it.
func (m *Proxy) hiddenSite(name string, alpn []string, list []byte, dial func(context.Context) (net.Conn, error)) mitm.Site {
	return mitm.Site{Name: name, ALPN: alpn, Roots: m.Roots, Dial: dial, ECHOnly: true,
		Lookup: func(context.Context) []byte { return list },
		Told:   func([]byte, time.Duration) {}}
}

// quiet is the way of a connection whose site the app looked up where nobody
// could see (inspect.Origin.Way): a request sent again goes to the same
// address, and nobody is asked about the name either.
type quiet struct {
	dial   func(context.Context) (net.Conn, error) // Request.Later
	hidden bool                                    // with list, as Request.keys
	list   []byte                                  // Request.list
}

// quietOf: nil if it is not such a connection.
func quietOf(r Request) *quiet {
	if r.keys == nil && (r.Seen || r.Dst == "") { // the program does not say
		return nil
	}
	q := quiet{hidden: r.keys != nil, list: r.list}
	if r.Later != nil {
		q.dial = r.dialLater
	}
	return &q
}

// ways is inspect.Origin.Way of a request on an intercepted connection.
type ways struct {
	quiet *quiet
	// other is Request.Elsewhere, and to a site that it was used for already.
	other Way
	to    string
}

// wayOf: nil if it says nothing.
func wayOf(r Request) *ways {
	w := ways{quiet: quietOf(r), other: r.Elsewhere}
	if w.quiet == nil && w.other == nil {
		return nil
	}
	return &w
}

// dialLater is Later without what to ask.
func (r Request) dialLater(ctx context.Context) (net.Conn, error) {
	c, _, err := r.Later(ctx)
	return c, err
}

// reopen opens another connection to the site of r for a request that was
// held until the first one had ended. as is the name that a redirect: rule
// led it by ("": its own), and hide as for site.
func (m *Proxy) reopen(ctx context.Context, r Request, proto, as string, hide bool) (*tls.Conn, error) {
	if r.Later == nil {
		return nil, errNoLater
	}
	ctx, cancel := context.WithTimeout(ctx, 2*handshakeTimeout)
	defer cancel()
	if r.keys != nil {
		return m.hiddenSite(r.Name, []string{proto}, r.list, r.dialLater).Open(ctx)
	}
	// First the connection: where the policies let none go now, nobody is
	// asked about the site either.
	raw, now, err := r.Later(ctx)
	if err != nil {
		return nil, err
	}
	dial, unused := firstly(raw, r.dialLater)
	defer unused()
	name, ask := r.Name, r.Ask
	if as != "" {
		name, ask = as, r.AskTo
	}
	if now != nil {
		ask = now
	}
	return m.site(r.App, name, []string{proto}, ask, dial, hide).Open(ctx) // Bare may be over by now
}

var errNoElsewhere = errors.New("a rewrite: line cannot lead to another site here")

// elsewhere opens a connection to another site for requests on r. It has to
// prove to be that site.
func (m *Proxy) elsewhere(ctx context.Context, r Request, name string, alpn []string) (*tls.Conn, error) {
	if r.Elsewhere == nil {
		return nil, errNoElsewhere
	}
	ctx, cancel := context.WithTimeout(ctx, 2*handshakeTimeout)
	defer cancel()
	open := func(ctx context.Context) (net.Conn, error) {
		c, _, err := r.Elsewhere.Dial(ctx, r.App, name, 443)
		return c, err
	}
	raw, err := open(ctx) // before anybody is asked about the site, as in reopen
	if err != nil {
		return nil, err
	}
	dial, unused := firstly(raw, open)
	defer unused()
	s := m.site(r.App, name, alpn, r.Elsewhere.Asker(r.App, name), dial, m.Bare(r.App, name))
	if net.ParseIP(name) != nil { // TLS names none, so there is nothing to hide
		s.ECHOnly, s.Lookup = false, func(context.Context) []byte { return nil }
	}
	return s.Open(ctx)
}

// firstly gives raw, and after that what dial does. unused closes raw if it
// was not asked for.
func firstly(raw net.Conn, dial func(context.Context) (net.Conn, error)) (first func(context.Context) (net.Conn, error), unused func()) {
	return func(ctx context.Context) (net.Conn, error) {
			if c := raw; c != nil {
				raw = nil
				return c, nil
			}
			return dial(ctx)
		}, func() {
			if raw != nil {
				_ = raw.Close()
			}
		}
}

// send sends req to the site name of the connection.
func (q quiet) send(m *Proxy, app config.App, name string, req *http.Request) (*http.Response, error) {
	alpn := []string{"h2", "http/1.1"}
	s := m.site(app, name, alpn, nil, q.dial, m.Bare(app, name))
	if q.hidden {
		s = m.hiddenSite(name, alpn, q.list, q.dial)
	}
	ctx, cancel := context.WithTimeout(req.Context(), handshakeTimeout)
	defer cancel()
	c, err := s.Open(ctx)
	if err != nil {
		return nil, err
	}
	return mitm.Once(c).RoundTrip(req)
}

var errQuietPort = errors.New("the app looked this site up in secret, so the request can only go to the same port again")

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
// hidden, as for those intercepted. more is as Request.Exchange, for the new
// one (nil: nothing).
func (m *Proxy) Send(d inspect.Draft, way Way, more func(*inspect.Options)) (id uint64, err error) {
	conf := m.cfg.Load()
	if conf == nil || !conf.On {
		return 0, errOffNow
	}
	from, err := m.Hub.Origin(d)
	if err != nil {
		return 0, err
	}
	app, _ := from.App.(config.App)
	options := inspect.Options{App: app}
	if more != nil {
		more(&options)
	}
	if w, ok := from.Way.(ways); ok {
		u, err := d.Address()
		if err != nil {
			return 0, err
		}
		q, name := w.quiet, strings.Trim(u.Hostname(), "[]")
		if p := u.Port(); w.other != nil && name != "" && (name == from.To || name == w.to) && (p == "" || p == "443") {
			// It went there because of a rewrite: line, and goes the same way.
			way, w.to = w.other, name
			options.Way = w
		} else if q != nil && strings.EqualFold(u.Hostname(), strings.TrimSuffix(from.Host, ".")) {
			if p := u.Port(); p != "" && p != "443" {
				return 0, errQuietPort
			}
			if q.dial == nil {
				return 0, errNoLater
			}
			options.Way = w
			return m.Hub.Send(d, options, func(req *http.Request) (*http.Response, error) {
				return q.send(m, app, req.URL.Hostname(), req)
			})
		}
	}
	return m.Hub.Send(d, options, func(req *http.Request) (*http.Response, error) {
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
		dial, unused := firstly(raw, func(ctx context.Context) (net.Conn, error) {
			c, _, err := way.Dial(ctx, app, name, port)
			return c, err
		})
		defer unused()
		// As in Intercept and connect.
		names, ledAs := []string{name}, Request{Name: name, To: led.To}
		if led.To != "" && led.To != name && port == 443 && conf.covers(led.Policy, name) {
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
