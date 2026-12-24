package intercept

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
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
	return &quiet{r.Later, r.keys != nil, r.list}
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

// sameSite reports whether the draft is for the site it was made from.
func sameSite(d inspect.Draft, from inspect.Origin) (_ *url.URL, same bool) {
	u, err := url.Parse(strings.TrimSpace(d.URL))
	return u, err == nil && strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.TrimSuffix(from.Host, "."))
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
	if q, ok := from.Way.(quiet); ok {
		if u, same := sameSite(d, from); same {
			if p := u.Port(); p != "" && p != "443" {
				return 0, errQuietPort
			}
			if q.dial == nil {
				return 0, errNoLater
			}
			return m.Hub.Send(d, inspect.Options{App: app, Way: q}, func(req *http.Request) (*http.Response, error) {
				return q.send(m, app, strings.TrimSuffix(from.Host, "."), req)
			})
		}
	}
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
		if led.To != "" && led.To != name && port == 443 && m.leads(conf, led.Policy, name) {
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
