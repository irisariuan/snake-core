// Package reach carries the requests of extensions (extension.Carrier). An
// extension has no connection of its own: it says what it wants, and what is
// here asks the site for it.
package reach

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/ruleset"
)

const (
	timeout   = 30 * time.Second
	redirects = 5
	// headers is the most bytes of the headers of an answer.
	headers = 64 << 10
)

// Dial opens a connection to port 443 of a site for the extension called name,
// the way the policies say, and to a Public address only.
type Dial func(ctx context.Context, name, site string) (net.Conn, error)

var special = func() (all []netip.Prefix) {
	// Addresses that are no site of the internet, beyond those of
	// ruleset.LocalNetwork (IANA's special-purpose registries).
	for _, p := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/128", "::ffff:0:0:0/96", "2001::/23", "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "3fff::/20", "5f00::/16", "fec0::/10",
	} {
		all = append(all, netip.MustParsePrefix(p))
	}
	return all
}()

// inside are the ranges of IPv6 addresses that carry one of IPv4, and at
// which byte: what goes there can come out at that one.
var inside = []struct {
	in netip.Prefix
	at int
}{
	{netip.MustParsePrefix("64:ff9b::/96"), 12}, // NAT64
	{netip.MustParsePrefix("2002::/16"), 2},     // 6to4
	{netip.MustParsePrefix("::/96"), 12},
}

// Public reports whether an address is one of the internet, and not of a
// network at home, of this device, or of nobody.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" || ruleset.LocalNetwork(a) {
		return false
	}
	for _, p := range special {
		if p.Contains(a) {
			return false
		}
	}
	for _, x := range inside {
		if x.in.Contains(a) {
			b := a.As16()
			return Public(netip.AddrFrom4([4]byte(b[x.at : x.at+4])))
		}
	}
	return true
}

// New makes a Carrier. roots are nil for those of the system.
func New(dial Dial, roots *x509.CertPool) extension.Carrier {
	return func(ctx context.Context, q extension.Order) (extension.Arrival, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return fetch(ctx, dial, roots, q)
	}
}

func fetch(ctx context.Context, dial Dial, roots *x509.CertPool, q extension.Order) (a extension.Arrival, err error) {
	t := &http.Transport{
		// Nothing of one request is there for the next: no connection, no
		// cookie, no proxy of the system.
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: headers,
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			site, port, err := net.SplitHostPort(addr)
			if err != nil || port != "443" {
				return nil, errors.New("only the usual port of https can be used")
			}
			return dial(ctx, q.Name, site)
		},
	}
	defer t.CloseIdleConnections()
	// Each address is looked at before it is asked, also those that a site
	// leads to. The script's address was, too, but that was elsewhere.
	check := func(r *http.Request) error {
		u, err := extension.Address(r.URL.String())
		if err != nil {
			return err
		}
		if !q.Allowed(u.Hostname()) {
			return fmt.Errorf("%s is not one of the sites that it may reach", u.Hostname())
		}
		return nil
	}
	c := http.Client{Transport: t, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > redirects {
			return errors.New("the site leads from one address to the next")
		}
		r.Header.Del("Referer")
		if err := check(r); err != nil {
			return fmt.Errorf("the site leads elsewhere: %w", err)
		}
		return nil
	}}
	var body io.Reader
	if q.Body != nil {
		body = strings.NewReader(*q.Body)
	}
	r, err := http.NewRequestWithContext(ctx, q.Method, q.URL, body)
	if err != nil {
		return a, errors.New("the request cannot be made")
	}
	for name, values := range q.Headers {
		for _, v := range values {
			r.Header.Add(name, v)
		}
	}
	if r.Header.Get("User-Agent") == "" {
		r.Header.Set("User-Agent", "Snake")
	}
	if err := check(r); err != nil {
		return a, err
	}
	resp, err := c.Do(r)
	if err != nil {
		return a, plain(err)
	}
	defer resp.Body.Close()
	a = extension.Arrival{URL: resp.Request.URL.String(), Status: resp.StatusCode, Headers: map[string][]string{}}
	for name, values := range resp.Header {
		for _, v := range values {
			name := strings.ToLower(name)
			a.Headers[name] = append(a.Headers[name], strings.ToValidUTF8(v, "\uFFFD"))
		}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(q.Most)+1))
	if err != nil {
		return a, plain(err)
	}
	if len(b) > q.Most {
		return a, fmt.Errorf("the answer is longer than %d KB", q.Most>>10)
	}
	if b = bytes.TrimPrefix(b, []byte("\uFEFF")); !utf8.Valid(b) {
		return a, errors.New("the answer is not text")
	}
	s := string(b)
	a.Body = &s
	return a, nil
}

// plain is an error without the address, which stands in the answer anyway.
func plain(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("the site did not answer in time")
	}
	var u interface{ Unwrap() error }
	if errors.As(err, &u) {
		if inner := u.Unwrap(); inner != nil {
			return inner
		}
	}
	return err
}
