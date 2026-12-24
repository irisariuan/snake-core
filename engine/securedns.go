package engine

import (
	"crypto/x509"
	"errors"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/securedns"
)

// Encrypted lookups: a policy's own DNS server may be asked over TLS or
// HTTPS (config.Leak.DNSProtocol), so that not even the tunnel's server
// reads or changes them. The connections are kept for the next lookups
// (shared/securedns).

// secureKey is one server as one tunnel reaches it.
type secureKey struct {
	tun Tunnel
	to  config.Resolver
}

// secureDNS holds the connections to encrypted DNS servers.
type secureDNS struct {
	mu      sync.Mutex
	clients map[secureKey]*securedns.Client
	roots   *x509.CertPool // tests; nil: the system's
	quiet   time.Duration  // tests; 0: the usual
}

// keep closes the connections through tunnels that are gone.
func (s *secureDNS) keep(tunnels map[string]Tunnel) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.clients) == 0 {
		return
	}
	run := map[Tunnel]bool{}
	for _, t := range tunnels {
		run[t] = true
	}
	for k, c := range s.clients {
		if !run[k.tun] {
			delete(s.clients, k)
			c.Close()
		}
	}
}

func (s *secureDNS) client(tun Tunnel, to config.Resolver) *securedns.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := secureKey{tun, to}
	if c := s.clients[k]; c != nil {
		return c
	}
	// Servers no policy names any more: their connections are closed by
	// now, or close by themselves.
	for k, c := range s.clients {
		if c.Unused() {
			delete(s.clients, k)
		}
	}
	c := securedns.New(securedns.Options{
		Server: securedns.Server{Addr: to.AddrPort(), Name: to.Name, HTTPS: to.Over == config.DNSOverHTTPS, Path: to.Path},
		Dial:   tun.DialContext, Roots: s.roots, Quiet: s.quiet,
	})
	if s.clients == nil {
		s.clients = map[secureKey]*securedns.Client{}
	}
	s.clients[k] = c
	return c
}

// errNoWay: the tunnel is up, but not for the server's address.
var errNoWay = errors.New("the tunnel does not lead to the encrypted DNS server")

// secureError is what the activity says of a lookup that failed.
func secureError(err error) string {
	switch {
	case errors.Is(err, securedns.ErrRefused):
		return securedns.ErrRefused.Error()
	case errors.Is(err, errNoWay):
		return err.Error()
	case securedns.Works(err):
		return "the encrypted DNS server's certificate is not valid for its name"
	}
	return "the encrypted DNS server did not answer"
}
