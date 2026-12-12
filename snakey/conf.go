// Package snakey runs a snakey tunnel (github.com/irisariuan/snakey-protocol)
// inside the process, the way package wg runs WireGuard: no interface in
// the system, connections are dialled through an in-memory network stack
// whose packets travel in the snakey session.
package snakey

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Conf is a snakey tunnel's configuration, kept as JSON text in the
// tunnel's conf field. It is the snakey program's client config with
// this device's key pair inside instead of in files beside it.
type Conf struct {
	// Name is the label of this device's key; the server lists the
	// device under the name its owner gives it there.
	Name string `json:"name"`
	// Pin identifies this device's key. The server must allow it
	// (`snakey device add`) before the tunnel connects.
	Pin string `json:"pin"`
	// Cert and Key are this device's key pair, PEM encoded.
	Cert string `json:"cert"`
	Key  string `json:"key"`
	// ServerPin is the only server key this device accepts.
	ServerPin string `json:"server_pin"`
	// Transports is the order to try: "quic", "ws". Empty means every
	// configured transport, fast path first.
	Transports []string `json:"transports,omitempty"`
	QUIC       *QUIC    `json:"quic,omitempty"`
	WS         *WS      `json:"ws,omitempty"`
	// MTU must match the server's. 0 means the protocol's default.
	MTU int `json:"mtu,omitempty"`
}

// QUIC is the fast path: HTTP/3 with CONNECT-IP on UDP.
type QUIC struct {
	Addr       string `json:"addr"`
	ServerName string `json:"server_name,omitempty"`
	KnockKey   string `json:"knock_key"`
	// Congestion is the congestion control for what this device sends
	// on the fast path: "" (none: the connections inside the tunnel
	// run their own) or "bbr" (paced; can help on a lossy or busy
	// uplink). The snakey library's transport.Congestion.
	Congestion string `json:"congestion,omitempty"`
}

// WS is the WebSocket transport, for use behind a CDN.
type WS struct {
	URL string `json:"url"`
	// PinOuter checks the outer TLS against the server pin instead of
	// the public certificate authorities (a server without a CDN).
	PinOuter bool `json:"pin_outer,omitempty"`
}

// invitePrefix and invite are the snakey program's invite: the line its
// server setup prints (cmd/snakey/setup.go in snakey-protocol). It names
// the server, holds no private key and is the same for every device.
const invitePrefix = "snakey-invite:"

type invite struct {
	Version   int    `json:"v"`
	ServerPin string `json:"server_pin"`
	KnockKey  string `json:"knock_key,omitempty"`
	Endpoints struct {
		QUICAddr string   `json:"quic_addr,omitempty"`
		WSURL    string   `json:"ws_url,omitempty"`
		PinOuter bool     `json:"pin_outer,omitempty"`
		Order    []string `json:"order"`
	} `json:"endpoints"`
}

// IsInvite reports whether text looks like a snakey invite.
func IsInvite(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(text), invitePrefix)
}

// Import turns a server's invite into a tunnel configuration: it makes
// this device's key pair (the private key never leaves the device) and
// returns the configuration as JSON text. Its Pin is what the server's
// owner must allow.
func Import(inviteLine, name string) (*Conf, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("the device needs a name")
	}
	rest, ok := strings.CutPrefix(strings.TrimSpace(inviteLine), invitePrefix)
	if !ok {
		return nil, errors.New("an invite starts with " + invitePrefix)
	}
	var inv invite
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || json.Unmarshal(raw, &inv) != nil {
		return nil, errors.New("the invite is damaged; copy the whole line")
	}
	if inv.Version != 1 {
		return nil, fmt.Errorf("this invite is version %d; this app understands version 1", inv.Version)
	}
	c := &Conf{Name: name, ServerPin: inv.ServerPin}
	if inv.Endpoints.QUICAddr != "" {
		c.QUIC = &QUIC{Addr: inv.Endpoints.QUICAddr, KnockKey: inv.KnockKey}
	}
	if inv.Endpoints.WSURL != "" {
		c.WS = &WS{URL: inv.Endpoints.WSURL, PinOuter: inv.Endpoints.PinOuter}
	}
	// The server's preferred order, kept to what the invite offers.
	for _, t := range inv.Endpoints.Order {
		if (t == "quic" && c.QUIC != nil) || (t == "ws" && c.WS != nil) {
			c.Transports = append(c.Transports, t)
		}
	}
	certPEM, keyPEM, pin, err := auth.GenerateIdentity(name)
	if err != nil {
		return nil, err
	}
	c.Cert, c.Key, c.Pin = string(certPEM), string(keyPEM), pin
	if _, _, err := c.build(); err != nil {
		return nil, err
	}
	return c, nil
}

// Parse reads a tunnel's conf text and checks it.
func Parse(conf string) (*Conf, error) {
	var c Conf
	if err := json.Unmarshal([]byte(conf), &c); err != nil {
		return nil, fmt.Errorf("the snakey configuration is not valid JSON: %w", err)
	}
	if _, _, err := c.build(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Text is the configuration as the JSON text Parse reads.
func (c *Conf) Text() string {
	b, _ := json.MarshalIndent(c, "", "  ")
	return string(b)
}

// build checks the configuration and returns what a dial needs.
func (c *Conf) build() (*tunnel.Dialer, []transport.Target, error) {
	if !auth.ValidPin(c.ServerPin) {
		return nil, nil, errors.New("no valid server pin")
	}
	id, err := tls.X509KeyPair([]byte(c.Cert), []byte(c.Key))
	if err != nil {
		return nil, nil, fmt.Errorf("this device's key: %w", err)
	}
	mtu := c.MTU
	if mtu == 0 {
		mtu = tunnel.DefaultMTU
	}
	// The same bounds as the snakey program (cmd/snakey/config.go).
	if mtu < 576 || mtu > 1372 {
		return nil, nil, fmt.Errorf("mtu %d is outside 576..1372", mtu)
	}
	byName := map[string]transport.Target{}
	if c.QUIC != nil {
		knock, err := auth.ParseKnockKey(c.QUIC.KnockKey)
		if err != nil {
			return nil, nil, errors.New("no valid knock key")
		}
		if c.QUIC.Addr == "" {
			return nil, nil, errors.New("quic has no address")
		}
		cc, err := transport.ParseCongestion(c.QUIC.Congestion)
		if err != nil {
			return nil, nil, err
		}
		byName["quic"] = transport.Target{Fast: &transport.FastTarget{Addr: c.QUIC.Addr, ServerName: c.QUIC.ServerName, Knock: knock, MTU: mtu, Congestion: cc}}
	}
	if c.WS != nil {
		if c.WS.URL == "" {
			return nil, nil, errors.New("ws has no URL")
		}
		t := &cdn.Target{URL: c.WS.URL}
		if c.WS.PinOuter {
			if t.OuterTLS, err = auth.PinOnlyTLS(c.ServerPin, ""); err != nil {
				return nil, nil, err
			}
			t.OuterTLS.NextProtos = []string{"http/1.1"}
		}
		byName["ws"] = transport.Target{WS: t}
	}
	order := c.Transports
	if len(order) == 0 {
		order = []string{"quic", "ws"}
	}
	var targets []transport.Target
	for _, name := range order {
		if t, ok := byName[name]; ok {
			targets = append(targets, t)
		} else if len(c.Transports) > 0 {
			return nil, nil, fmt.Errorf("transport %q is listed but not configured", name)
		}
	}
	if len(targets) == 0 {
		return nil, nil, errors.New("the configuration names no way to reach the server")
	}
	return &tunnel.Dialer{Identity: id, ServerPin: c.ServerPin, Shape: shape.Default}, targets, nil
}
