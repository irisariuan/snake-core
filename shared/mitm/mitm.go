// Package mitm holds the parts of HTTPS interception that the client core
// (its package mitm) and the router (snake, internal/mitm) share: the
// certificate authority, the lookup of a site's Encrypted Client Hello (ECH)
// configuration, and the relay between the two TLS connections, as bytes or
// as HTTP. What is intercepted, and what happens when either side refuses,
// is theirs.
//
// The "app" here is whoever opened the connection: on the router, a device.
package mitm
