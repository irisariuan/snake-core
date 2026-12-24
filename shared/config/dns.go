package config

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
)

// How a DNS server is asked (DNS.Protocol).
const (
	DNSPlain     = "udp"
	DNSOverTLS   = "dot" // port 853
	DNSOverHTTPS = "doh" // port 443
)

// DNSPath is the path of DNS over HTTPS unless DNS.Path says so.
const DNSPath = "/dns-query"

// ResolverNames are the names on the certificates of well-known DNS servers,
// by address, so that encrypted DNS works without typing one.
var ResolverNames = map[string]string{
	"9.9.9.9":         "dns.quad9.net",
	"149.112.112.112": "dns.quad9.net",
	"9.9.9.11":        "dns11.quad9.net",
	"1.1.1.1":         "cloudflare-dns.com",
	"1.0.0.1":         "cloudflare-dns.com",
	"8.8.8.8":         "dns.google",
	"8.8.4.4":         "dns.google",
	"94.140.14.14":    "dns.adguard-dns.com",
	"94.140.15.15":    "dns.adguard-dns.com",
	"208.67.222.222":  "dns.opendns.com",
	"208.67.220.220":  "dns.opendns.com",
	"194.242.2.2":     "dns.mullvad.net",
}

// DNS are the settings of a DNS server.
type DNS struct {
	Server   string // its address
	Protocol string // DNSOverTLS, DNSOverHTTPS or DNSPlain ("" is the same)
	TLSName  string // on its certificate ("": from ResolverNames)
	Path     string // of DNS over HTTPS ("": DNSPath)
}

// Resolver is an encrypted DNS server. The zero one is none.
type Resolver struct {
	Over string // DNSOverTLS or DNSOverHTTPS
	Addr netip.Addr
	Name string // on its certificate
	Path string // DNSOverHTTPS
}

// AddrPort is where the server is asked.
func (r Resolver) AddrPort() netip.AddrPort {
	if r.Over == DNSOverHTTPS {
		return netip.AddrPortFrom(r.Addr, 443)
	}
	return netip.AddrPortFrom(r.Addr, 853)
}

// Encrypted is the server to ask when it is asked encrypted, else the
// zero Resolver.
func (d DNS) Encrypted() Resolver {
	if d.Protocol != DNSOverTLS && d.Protocol != DNSOverHTTPS {
		return Resolver{}
	}
	a, err := netip.ParseAddr(d.Server)
	if err != nil {
		return Resolver{}
	}
	r := Resolver{Over: d.Protocol, Addr: a, Name: d.TLSName}
	if r.Name == "" {
		r.Name = ResolverNames[a.String()]
	}
	if r.Over == DNSOverHTTPS {
		if r.Path = d.Path; r.Path == "" {
			r.Path = DNSPath
		}
	}
	return r
}

// Check says what keeps the server from being asked encrypted, if it should be.
func (d DNS) Check() error {
	switch d.Protocol {
	case "", DNSPlain:
		return nil
	case DNSOverTLS, DNSOverHTTPS:
	default:
		return fmt.Errorf("DNS protocol %q: want udp, dot or doh", d.Protocol)
	}
	r := d.Encrypted()
	if !r.Addr.IsValid() {
		return errors.New("encrypted DNS needs the address of a DNS server")
	}
	if r.Name == "" {
		return fmt.Errorf("encrypted DNS needs the name on the certificate of the DNS server %s", d.Server)
	}
	if _, err := netip.ParseAddr(r.Name); err != nil && !hostName.MatchString(r.Name) {
		return fmt.Errorf("%q is not a name a certificate can have", r.Name)
	}
	if r.Over == DNSOverHTTPS && !dohPath.MatchString(r.Path) {
		return fmt.Errorf("the path %q of DNS over HTTPS: want one such as /dns-query", r.Path)
	}
	return nil
}

var dohPath = regexp.MustCompile(`^/[A-Za-z0-9._~/?=&%-]*$`)
