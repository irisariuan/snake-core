// Package mitm holds the parts of HTTPS interception that the client core
// (its package mitm) and the router (snake, internal/mitm) share: the
// certificate authority, the lookup of a site's Encrypted Client Hello (ECH)
// configuration, and the relay between the two TLS connections, as bytes or
// as HTTP. What is intercepted, and what happens when either side refuses,
// is theirs.
//
// The "app" here is whoever opened the connection: on the router, a device.
package mitm

import (
	"errors"
	"net"
	"strings"
)

// UnknownCA reports whether a handshake with an app failed because the app
// does not know the authority (the alert unknown_ca), as Firefox says until
// it has read or been given the certificate. That holds for every site,
// unlike the refusal of an app that pins a site's certificate.
func UnknownCA(err error) bool {
	var op *net.OpError
	// crypto/tls exports no type for an alert received over TCP.
	return errors.As(err, &op) && op.Op == "remote error" && op.Err != nil && strings.Contains(op.Err.Error(), "unknown certificate authority")
}
