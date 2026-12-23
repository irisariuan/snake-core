package snakey

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
)

// Identity is this device's own key pair for passes: the keys a router
// books a pass for (only the public halves leave the device). It is kept
// and reused, so a router and server see the same device each time.
type Identity struct {
	Name string `json:"name"`
	Pin  string `json:"pin"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
	// MambaKey is the Mamba private key, MambaPub its public key.
	MambaKey string `json:"mamba_key"`
	MambaPub string `json:"mamba_pub"`
}

// NewIdentity makes a fresh identity.
func NewIdentity(name string) (*Identity, error) {
	if name == "" {
		return nil, errors.New("the device needs a name")
	}
	certPEM, keyPEM, pin, err := auth.GenerateIdentity(name)
	if err != nil {
		return nil, err
	}
	priv, pub, err := mamba.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &Identity{Name: name, Pin: pin, Cert: string(certPEM), Key: string(keyPEM), MambaKey: priv.String(), MambaPub: pub.String()}, nil
}

// Valid reports whether the identity's parts fit together.
func (id *Identity) Valid() bool {
	if id == nil || !auth.ValidPin(id.Pin) {
		return false
	}
	k, err := mamba.ParseKey(id.MambaKey)
	if err != nil {
		return false
	}
	pub, err := mamba.PublicKey(k)
	return err == nil && pub.String() == id.MambaPub && id.Cert != "" && id.Key != ""
}

// IsPass reports whether text looks like a pass token.
func IsPass(text string) bool { _, err := pass.ParseToken(text); return err == nil }

// PassGrace is how long a pass stays good after its session ended, as its
// token says: within it the device may connect again with the same token
// (0: the pass ends with the session, or the token is not one).
func PassGrace(token string) time.Duration {
	t, err := pass.ParseToken(token)
	if err != nil || t.Grace <= 0 {
		return 0
	}
	return time.Duration(t.Grace) * time.Second
}

// PassSkips is how many servers the session of a pass skips, and PassCarries
// what connections may use it: a server on the way may keep some networks to
// itself, which only the ordinary way reaches.
func PassSkips(token string) int {
	t, err := pass.ParseToken(token)
	if err != nil {
		return 0
	}
	return len(t.Through)
}

func PassCarries(token string) func(netip.Addr) bool {
	t, err := pass.ParseToken(token)
	if err != nil {
		return func(netip.Addr) bool { return false }
	}
	return t.Carries
}

// PassClients returns clients for the pass service of the tunnel's own
// server, at each address it likely has; none while not connected. They ask
// through the tunnel only.
func (t *Tunnel) PassClients() (out []*pass.Client) {
	t.mu.RLock()
	p, live := t.params, t.live
	t.mu.RUnlock()
	if live == nil {
		return nil
	}
	p.DNS = live.Params().DNS // they can arrive late
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: t.DialContext, DisableKeepAlives: true}}
	for _, a := range pass.Gateways(p) {
		out = append(out, &pass.Client{Gateway: a, HTTP: hc})
	}
	return out
}

// Ping is how long the tunnel's own server takes to answer (0: it does
// not, or not in time).
func (t *Tunnel) Ping(ctx context.Context) time.Duration {
	for _, c := range t.PassClients() {
		start := time.Now()
		conn, err := t.DialContext(ctx, "tcp", netip.AddrPortFrom(c.Gateway, pass.DefaultPort).String())
		// Never 0, which means no answer: Windows' clock moves in steps.
		took := max(time.Since(start), 100*time.Microsecond)
		if err == nil {
			conn.Close()
			return took
		}
		if strings.Contains(err.Error(), "refused") { // an answer, too
			return took
		}
	}
	return 0
}

// FromPass makes a tunnel configuration from a pass token and the
// identity the pass was booked for. Open such a tunnel with Options.Once:
// when its session ends, the pass is good for another one only within
// PassGrace.
func FromPass(token string, id *Identity) (*Conf, error) {
	t, err := pass.ParseToken(token)
	if err != nil {
		return nil, err
	}
	if !id.Valid() {
		return nil, errors.New("pass: this device's pass keys are damaged")
	}
	c := &Conf{Name: id.Name, Pin: id.Pin, Cert: id.Cert, Key: id.Key, ServerPin: t.ServerPin}
	if t.QUICAddr != "" && t.KnockKey != "" {
		c.QUIC = &QUIC{Addr: t.QUICAddr, ServerName: t.QUICServerName, KnockKey: t.KnockKey}
	}
	if t.WSURL != "" {
		c.WS = &WS{URL: t.WSURL, PinOuter: t.PinOuter}
	}
	if t.MambaAddr != "" && t.MambaKey != "" {
		c.Mamba = &Mamba{Addr: t.MambaAddr, ServerKey: t.MambaKey, Key: id.MambaKey, Pub: id.MambaPub}
	}
	if t.CobraAddr != "" && t.MambaKey != "" {
		// Cobra uses the Mamba keys; it keeps its own copy only when
		// the pass offers no Mamba.
		c.Cobra = &Cobra{Addr: t.CobraAddr}
		if c.Mamba == nil {
			c.Cobra.ServerKey, c.Cobra.Key, c.Cobra.Pub = t.MambaKey, id.MambaKey, id.MambaPub
		}
	}
	offered := c.Offered()
	for _, n := range t.Order {
		if n = snakeyconf.TransportName(n); slices.Contains(offered, n) && !slices.Contains(c.Transports, n) {
			c.Transports = append(c.Transports, n)
		}
	}
	if _, _, err := c.Dialer(); err != nil {
		return nil, err
	}
	return c, nil
}
