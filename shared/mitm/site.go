package mitm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// Site is how to open a connection to a site that is known to be the site: by
// its certificate, and with its name hidden where the site offers that.
type Site struct {
	Name  string
	ALPN  []string
	Roots *x509.CertPool // nil: the system's
	// Dial opens a connection, with nothing sent on it yet.
	Dial func(ctx context.Context) (net.Conn, error)
	// Lookup is the site's ECH configuration: nil, it has none. Told gets
	// what the site itself says instead (nil: none), for so long.
	Lookup func(ctx context.Context) []byte
	Told   func(cfg []byte, ttl time.Duration)
	// ECHOnly: a site whose name cannot be hidden is not contacted.
	ECHOnly bool
}

// ErrNoECH: see Site.ECHOnly.
var ErrNoECH = errors.New("the name of this site cannot be hidden, and Snake is set not to send it in clear")

var errClientCert = errors.New("the site asks for a client certificate")

// Outer returns why the handshake of c failed, which offered ECH or did not. A
// certificate that was refused after it did, and the server did not take it, was for the name in
// clear: it tells nothing of the site, so the error is no
// CertificateVerificationError then.
func Outer(c *tls.Conn, offered bool, err error) error {
	var no *tls.CertificateVerificationError
	if offered && errors.As(err, &no) && !c.ConnectionState().ECHAccepted {
		return fmt.Errorf("the server did not take the hidden name: %v", err)
	}
	return err
}

// Open opens the connection. Its TLS runs on a Watched.
func (s Site) Open(ctx context.Context) (*tls.Conn, error) {
	ech := s.Lookup(ctx)
	for first := true; ; first = false {
		if ech == nil && s.ECHOnly {
			return nil, ErrNoECH
		}
		raw, err := s.Dial(ctx)
		if err != nil {
			return nil, err
		}
		conf := &tls.Config{ServerName: s.Name, NextProtos: s.ALPN, RootCAs: s.Roots, MinVersion: tls.VersionTLS12,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return nil, errClientCert }}
		if ech != nil {
			conf.MinVersion = tls.VersionTLS13 // ECH needs it
			conf.EncryptedClientHelloConfigList = ech
		}
		c := tls.Client(Watch(raw), conf)
		if err = c.HandshakeContext(ctx); err == nil {
			return c, nil
		}
		err = Outer(c, ech != nil, err)
		_ = raw.Close()
		var rej *tls.ECHRejectionError
		if !errors.As(err, &rej) || !first {
			return nil, err
		}
		// The site proved who it is and turned the configuration down: with
		// new keys, or because it no longer does ECH.
		if ech = nil; len(rej.RetryConfigList) > 0 {
			ech = rej.RetryConfigList
			s.Told(ech, MinTTL)
		} else {
			s.Told(nil, RejectedTTL)
		}
	}
}

// Once is a RoundTripper for one request on a connection to its site, which
// it closes at the end of the answer. It does not follow redirects.
func Once(site AppConn) http.RoundTripper { return &once{site: site} }

// OnceAs is Once for a site that was asked for as as (HTTP.As, "": as host).
func OnceAs(site AppConn, host, as string) http.RoundTripper {
	return onceAs{relayed{&HTTP{Host: host, As: as}}, Once(site)}
}

type onceAs struct {
	h  relayed
	up http.RoundTripper
}

func (o onceAs) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := o.up.RoundTrip(o.h.asked(req))
	if err == nil {
		o.h.told(resp, req)
	}
	return resp, err
}

type once struct{ site AppConn }

func (o *once) RoundTrip(req *http.Request) (*http.Response, error) {
	var up http.RoundTripper
	if c, ok := o.site.(*tls.Conn); ok && c.ConnectionState().NegotiatedProtocol == "h2" {
		cc, err := (&http2.Transport{DisableCompression: true}).NewClientConn(o.site)
		if err != nil {
			_ = o.site.Close()
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return nil, err
		}
		up = cc
	} else {
		var took sync.Once
		dial := func(context.Context, string, string) (net.Conn, error) {
			var c net.Conn
			if took.Do(func() { c = o.site }); c == nil {
				return nil, errors.New("the connection to the site has ended")
			}
			return c, nil
		}
		up = &http.Transport{DisableCompression: true, DisableKeepAlives: true,
			TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
			DialContext:  dial, DialTLSContext: dial}
	}
	resp, err := up.RoundTrip(req)
	if err != nil {
		_ = o.site.Close()
		return nil, err
	}
	if raw, ok := o.site.NetConn().(*Watched); ok && resp.ProtoMajor == 1 && req.Method != http.MethodHead && resp.ContentLength < 0 &&
		len(resp.TransferEncoding) == 0 && resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body = &untilEnd{resp.Body, raw}
	}
	if c, ok := resp.Body.(io.ReadWriteCloser); ok { // switched to another protocol
		resp.Body = &lastConn{c, o.site}
		return resp, nil
	}
	resp.Body = &lastBody{resp.Body, o.site}
	return resp, nil
}

// lastConn is lastBody of a connection that goes on in another protocol.
type lastConn struct {
	io.ReadWriteCloser
	site AppConn
}

func (c *lastConn) Close() error {
	err := c.ReadWriteCloser.Close()
	_ = c.site.Close()
	return err
}

// lastBody closes the connection with the body.
type lastBody struct {
	io.ReadCloser
	site AppConn
}

func (b *lastBody) Close() error {
	err := b.ReadCloser.Close()
	_ = b.site.Close()
	return err
}
