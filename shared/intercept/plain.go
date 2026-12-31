package intercept

import (
	"context"
	"net"
	"net/http"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/mitm"
)

// Connections without TLS (http://, port 80) to the sites on a policy's list.
// No certificate is shown, so no app can refuse one, and nothing proves who the
// site is: that is how the app asked for it.

// WantsPlain reports whether a connection without TLS to a site, which the
// policy took (0: none), is to be given to InterceptPlain.
func (m *Proxy) WantsPlain(app config.App, policy int, name string) bool {
	return name != "" && m.On(policy) && m.cfg.Load().covers(policy, app, name)
}

// InterceptPlain takes over a connection without TLS, of which Name is the
// Host of its first request. done: it did, and both connections are closed; with
// an error the app's is not yet, so that the caller can note why first.
// Otherwise the caller joins the app with r.Up. A redirect: rule to a name has
// the site asked for as that name; the server of an address is asked for Name.
func (m *Proxy) InterceptPlain(r Request) (done bool, err error) {
	if r.Up == nil || !m.WantsPlain(r.App, r.Policy, r.Name) {
		return false, nil
	}
	as := ""
	if r.toName() && r.To != r.Name {
		as = r.To
	}
	defer m.active.Add(-1)
	if m.active.Add(1) > m.most() {
		m.busy.Add(1)
		if as != "" {
			r.Up.Close()
			return true, errNotLed
		}
		return false, nil
	}
	m.intercepted.Add(1)
	conn := uint64(0)
	if r.Began != nil {
		conn = r.Began()
	}
	r.Seen = true // the name is in clear on the way: nothing about it is secret
	app, site := mitm.Clear(r.Client), mitm.Clear(r.Up)
	rules := m.rulesOf(r)
	o := &open{app: r.App, policy: r.Policy, name: r.Name, fakes: r.Ended, led: as != ""}
	m.track(o, true)
	defer m.track(o, false)
	cut := func() {
		app.Close()
		site.Close()
	}
	if as == "" && rules() == nil && !m.Hub.Looks() {
		m.begun(o, false, cut)
		mitm.Relay(app, site, nil)
		return true, nil
	}
	h := m.http(r, o, rules, conn, "http/1.1", true)
	h.App, h.Site, h.As = app, site, as
	h.Lists = func(name string) bool {
		return m.WantsPlain(r.App, r.Policy, strings.TrimSuffix(strings.ToLower(name), "."))
	}
	h.NoTLS = func() bool {
		p, ok := m.passes(keyOf(r.App, r.Name), false)
		return ok && !p.site
	}
	h.Began = func(stop func()) {
		if as != "" { // at once, as in Intercept
			end := stop
			stop = func() { end(); cut() }
		}
		m.begun(o, true, stop)
	}
	if r.Later != nil {
		h.Reopen = func(ctx context.Context) (mitm.AppConn, error) {
			ctx, cancel := context.WithTimeout(ctx, 2*handshakeTimeout)
			defer cancel()
			c, err := r.dialLater(ctx)
			if err != nil {
				return nil, err
			}
			return mitm.Clear(c), nil
		}
	}
	h.Relay()
	return true, nil
}

// sendPlain sends a request without TLS on raw, where led says what the site is
// asked for as.
func (m *Proxy) sendPlain(raw net.Conn, app config.App, led Led, req *http.Request) (*http.Response, error) {
	name, as := req.URL.Hostname(), ""
	if r := (&Request{To: led.To}); r.toName() && led.To != name && m.WantsPlain(app, led.Policy, name) {
		as = led.To
	}
	return mitm.OnceAs(mitm.Clear(raw), name, as, m.Window).RoundTrip(req)
}
