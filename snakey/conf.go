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
	"slices"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/cobra"
	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/krait/meet"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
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
	// Transports is the order to try. The protocols are named after
	// snakes and each has a config name: "mamba" (Mamba), "krait"
	// (Krait), "cobra" (Cobra), "quic" or "viper" (Viper), "ws" or "boa" (Boa). One entry
	// pins the tunnel to that protocol. Empty means every configured one,
	// in the order Mamba, Krait, Cobra, Viper, Boa (the snakey program's
	// default).
	Transports []string `json:"transports,omitempty"`
	QUIC       *QUIC    `json:"quic,omitempty"`
	WS         *WS      `json:"ws,omitempty"`
	Mamba      *Mamba   `json:"mamba,omitempty"`
	Krait      *Krait   `json:"krait,omitempty"`
	Cobra      *Cobra   `json:"cobra,omitempty"`
	// Passthrough makes Mamba, Krait and Cobra encrypt only the headers of
	// packets whose payload is already encrypted (TLS after its
	// handshake, QUIC short headers). Off by default: those payloads then
	// cross unencrypted and unchecked by the tunnel. It covers what this
	// device sends; the server decides for what it sends.
	Passthrough bool `json:"passthrough,omitempty"`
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

// Mamba is the Mamba protocol: Noise over plain UDP, the smallest
// per-packet overhead.
type Mamba struct {
	Addr string `json:"addr"`
	// ServerKey is the server's Mamba public key.
	ServerKey string `json:"server_key"`
	// Key is this device's Mamba private key.
	Key string `json:"key"`
	// Pub is this device's Mamba public key, the one the server's owner
	// adds to the device's entry (mamba_key). Kept for showing; Parse
	// refuses one that does not belong to Key.
	Pub string `json:"pub,omitempty"`
	// NoOffload keeps the kernel from joining datagrams (UDP GSO/GRO).
	// Offload is used only where the kernel has it (Linux, so Android);
	// elsewhere this changes nothing.
	NoOffload bool `json:"no_offload,omitempty"`
}

// Krait is Mamba to a server that has no open port: both sides find each
// other through a meeting point and connect directly. It uses the Mamba
// keys, as Cobra does.
type Krait struct {
	// Meet is the meeting point's URL, Room the server's room there.
	Meet string `json:"meet"`
	Room string `json:"room"`
	// STUN are the servers that tell this device its public address,
	// host:port (empty: the library's default).
	STUN      []string `json:"stun,omitempty"`
	ServerKey string   `json:"server_key,omitempty"`
	Key       string   `json:"key,omitempty"`
	Pub       string   `json:"pub,omitempty"`
	// NoOffload is as for Mamba.
	NoOffload bool `json:"no_offload,omitempty"`
}

// Cobra is the Cobra protocol: Noise-encrypted bytes over several TCP
// connections, for networks that block UDP. It uses the Mamba keys: when
// ServerKey and Key are empty, the Mamba block's are used.
type Cobra struct {
	Addr      string `json:"addr"`
	ServerKey string `json:"server_key,omitempty"`
	Key       string `json:"key,omitempty"`
	Pub       string `json:"pub,omitempty"`
	// Lanes is how many TCP connections to use; 0 is the library's
	// default (4).
	Lanes int `json:"lanes,omitempty"`
}

// MambaPub is this device's Mamba public key (Mamba, Krait and
// Cobra share it): what the server's owner adds beside the pin. Empty without one.
func (c *Conf) MambaPub() string {
	if c.Mamba != nil && c.Mamba.Pub != "" {
		return c.Mamba.Pub
	}
	if c.Cobra != nil && c.Cobra.Pub != "" {
		return c.Cobra.Pub
	}
	if c.Krait != nil {
		return c.Krait.Pub
	}
	return ""
}

// Protocols are the config names of the snake family, in the order a
// tunnel tries them when it lists none.
var Protocols = []string{"mamba", "krait", "cobra", "quic", "ws"}

// ProtocolName is a config name's snake name: Mamba, Krait, Cobra, Viper or Boa.
func ProtocolName(name string) string { return transport.ProtocolName(canonical(name)) }

// canonical maps a snake name to its config name: viper is quic, boa
// is ws. Other names come back lower-cased.
func canonical(name string) string {
	switch n := strings.ToLower(strings.TrimSpace(name)); n {
	case "viper":
		return "quic"
	case "boa":
		return "ws"
	default:
		return n
	}
}

// Offered lists the protocols this configuration can use, in the
// default order.
func (c *Conf) Offered() []string {
	var out []string
	for _, n := range Protocols {
		if n == "mamba" && c.Mamba != nil || n == "krait" && c.Krait != nil || n == "cobra" && c.Cobra != nil || n == "quic" && c.QUIC != nil || n == "ws" && c.WS != nil {
			out = append(out, n)
		}
	}
	return out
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
	// MambaKey is the server's Mamba public key.
	MambaKey  string `json:"mamba_key,omitempty"`
	Endpoints struct {
		QUICAddr  string   `json:"quic_addr,omitempty"`
		MambaAddr string   `json:"mamba_addr,omitempty"`
		CobraAddr string   `json:"cobra_addr,omitempty"`
		KraitMeet string   `json:"krait_meet,omitempty"`
		KraitRoom string   `json:"krait_room,omitempty"`
		KraitSTUN []string `json:"krait_stun,omitempty"`
		WSURL     string   `json:"ws_url,omitempty"`
		PinOuter  bool     `json:"pin_outer,omitempty"`
		// Partial: the server has more protocols than the invite names
		// (without a host it can name only Krait).
		Partial bool     `json:"partial,omitempty"`
		Order   []string `json:"order"`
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
	return importWith(inviteLine, name, nil)
}

// importWith is Import with keys made earlier (pairing sends their public
// halves before the invite arrives); nil makes new ones.
func importWith(inviteLine, name string, keys *deviceKeys) (*Conf, error) {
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
	if (inv.Endpoints.MambaAddr != "" || inv.Endpoints.CobraAddr != "" || inv.Endpoints.KraitMeet != "") && inv.MambaKey != "" {
		// This device's own Mamba key (the snakey program uses a key
		// apart from the TLS one), made here like the TLS key. Cobra
		// and Krait use the same key; they keep a copy only without Mamba.
		priv, pub, err := mamba.GenerateKey()
		if keys != nil {
			priv, err = keys.mambaPriv, nil
			pub, _ = mamba.PublicKey(priv)
		}
		if err != nil {
			return nil, err
		}
		if inv.Endpoints.MambaAddr != "" {
			c.Mamba = &Mamba{Addr: inv.Endpoints.MambaAddr, ServerKey: inv.MambaKey, Key: priv.String(), Pub: pub.String()}
		}
		if inv.Endpoints.CobraAddr != "" {
			c.Cobra = &Cobra{Addr: inv.Endpoints.CobraAddr}
			if c.Mamba == nil {
				c.Cobra.ServerKey, c.Cobra.Key, c.Cobra.Pub = inv.MambaKey, priv.String(), pub.String()
			}
		}
		if ep := inv.Endpoints; ep.KraitMeet != "" {
			c.Krait = &Krait{Meet: ep.KraitMeet, Room: ep.KraitRoom, STUN: ep.KraitSTUN}
			if c.Mamba == nil {
				c.Krait.ServerKey, c.Krait.Key, c.Krait.Pub = inv.MambaKey, priv.String(), pub.String()
			}
		}
	}
	// The server's preferred order, kept to what the invite offers. Krait
	// alone is no order (a server without a host has nothing else to
	// name): it would read as this device's choice of one protocol, and
	// those the server names later would never be tried.
	order := inv.Endpoints.Order
	if len(order) == 1 && canonical(order[0]) == "krait" {
		order = nil
	}
	offered := c.Offered()
	for _, t := range order {
		if t = canonical(t); slices.Contains(offered, t) && !slices.Contains(c.Transports, t) {
			c.Transports = append(c.Transports, t)
		}
	}
	if keys != nil {
		c.Cert, c.Key, c.Pin = keys.cert, keys.key, keys.pin
	} else {
		certPEM, keyPEM, pin, err := auth.GenerateIdentity(name)
		if err != nil {
			return nil, err
		}
		c.Cert, c.Key, c.Pin = string(certPEM), string(keyPEM), pin
	}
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
	if c.Mamba != nil {
		if c.Mamba.Addr == "" {
			return nil, nil, errors.New("mamba has no address")
		}
		server, err := mamba.ParseKey(c.Mamba.ServerKey)
		if err != nil {
			return nil, nil, fmt.Errorf("mamba server_key: %w", err)
		}
		key, err := mamba.ParseKey(c.Mamba.Key)
		if err != nil {
			return nil, nil, fmt.Errorf("mamba key: %w", err)
		}
		if c.Mamba.Pub != "" {
			pub, err := mamba.PublicKey(key)
			if err != nil || pub.String() != c.Mamba.Pub {
				return nil, nil, errors.New("mamba pub does not belong to mamba key")
			}
		}
		byName["mamba"] = transport.Target{Mamba: &mamba.Target{Addr: c.Mamba.Addr, ServerKey: server, Key: key, NoOffload: c.Mamba.NoOffload, Passthrough: c.Passthrough}}
	}
	if c.Krait != nil {
		if err := krait.CheckMeet(c.Krait.Meet); err != nil {
			return nil, nil, fmt.Errorf("krait: %w", err)
		}
		if !meet.ValidRoom(c.Krait.Room) {
			return nil, nil, errors.New("krait has no valid room")
		}
		for _, s := range c.Krait.STUN {
			if err := krait.CheckSTUN(s); err != nil {
				return nil, nil, fmt.Errorf("krait: %w", err)
			}
		}
		server, key, err := c.sharedKeys("krait", c.Krait.ServerKey, c.Krait.Key, c.Krait.Pub)
		if err != nil {
			return nil, nil, err
		}
		byName["krait"] = transport.Target{Krait: &krait.Target{Meet: c.Krait.Meet, Room: c.Krait.Room, STUN: c.Krait.STUN,
			ServerKey: server, Key: key, NoOffload: c.Krait.NoOffload, Passthrough: c.Passthrough}}
	}
	if c.Cobra != nil {
		if c.Cobra.Addr == "" {
			return nil, nil, errors.New("cobra has no address")
		}
		server, key, err := c.sharedKeys("cobra", c.Cobra.ServerKey, c.Cobra.Key, c.Cobra.Pub)
		if err != nil {
			return nil, nil, err
		}
		if c.Cobra.Lanes < 0 || c.Cobra.Lanes > cobra.MaxLanes {
			return nil, nil, fmt.Errorf("cobra lanes %d is outside 0..%d", c.Cobra.Lanes, cobra.MaxLanes)
		}
		byName["cobra"] = transport.Target{Cobra: &cobra.Target{Addr: c.Cobra.Addr, ServerKey: server, Key: key, Lanes: c.Cobra.Lanes, Passthrough: c.Passthrough}}
	}
	order := c.Transports
	if len(order) == 0 {
		order = Protocols
	}
	var targets []transport.Target
	for _, name := range order {
		if t, ok := byName[canonical(name)]; ok {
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

// sharedKeys are the keys of a protocol that uses the Mamba keys: its own
// copy (sk, k and pub), or the Mamba block's when it has none.
func (c *Conf) sharedKeys(name, sk, k, pubText string) (server, key mamba.Key, err error) {
	if sk == "" && k == "" && c.Mamba != nil {
		sk, k, pubText = c.Mamba.ServerKey, c.Mamba.Key, ""
	}
	if server, err = mamba.ParseKey(sk); err != nil {
		return server, key, fmt.Errorf("%s server_key: %w", name, err)
	}
	if key, err = mamba.ParseKey(k); err != nil {
		return server, key, fmt.Errorf("%s key: %w", name, err)
	}
	if pubText != "" {
		if pub, err := mamba.PublicKey(key); err != nil || pub.String() != pubText {
			return server, key, fmt.Errorf("%s pub does not belong to %s key", name, name)
		}
	}
	return server, key, nil
}

// serverMambaKey is the server's Mamba key as this configuration knows it:
// Mamba's, or without Mamba the copy Cobra or Krait keeps.
func (c *Conf) serverMambaKey() string {
	switch {
	case c.Mamba != nil:
		return c.Mamba.ServerKey
	case c.Cobra != nil:
		return c.Cobra.ServerKey
	case c.Krait != nil:
		return c.Krait.ServerKey
	}
	return ""
}

// ApplyInvite brings the configuration's server details up to a newer
// invite line from the same server (a session tells its device the
// server's current invite): its pin, and the address and keys of each
// protocol it offers. Protocols it no longer offers are dropped, unless
// the invite is partial: then they stay, with the server's new keys (but a
// changed port or path, or a protocol switched off, stays unknown to this
// device until the server has a host to name). New ones
// are added where this device can use them (Mamba, Krait and Cobra need this
// device's Mamba key, which the server must already know), and join the
// order unless it pins one protocol. This device's own keys and choices
// stay. It reports whether anything changed; on an error the
// configuration is unchanged.
func (c *Conf) ApplyInvite(line string) (bool, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), invitePrefix)
	if !ok {
		return false, errors.New("an invite starts with " + invitePrefix)
	}
	var inv invite
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || json.Unmarshal(raw, &inv) != nil {
		return false, errors.New("the invite is damaged")
	}
	if inv.Version != 1 || !auth.ValidPin(inv.ServerPin) {
		return false, fmt.Errorf("this invite (version %d) is not one this app reads", inv.Version)
	}
	next := *c
	ep := inv.Endpoints
	next.ServerPin = inv.ServerPin
	if ep.Partial {
		if ep.QUICAddr == "" && c.QUIC != nil {
			ep.QUICAddr = c.QUIC.Addr
			if inv.KnockKey == "" {
				inv.KnockKey = c.QUIC.KnockKey
			}
		}
		if ep.WSURL == "" && c.WS != nil {
			ep.WSURL, ep.PinOuter = c.WS.URL, c.WS.PinOuter
		}
		if ep.MambaAddr == "" && c.Mamba != nil {
			ep.MambaAddr = c.Mamba.Addr
		}
		if ep.CobraAddr == "" && c.Cobra != nil {
			ep.CobraAddr = c.Cobra.Addr
		}
		if ep.KraitMeet == "" && c.Krait != nil {
			ep.KraitMeet, ep.KraitRoom, ep.KraitSTUN = c.Krait.Meet, c.Krait.Room, c.Krait.STUN
		}
		if inv.MambaKey == "" {
			inv.MambaKey = c.serverMambaKey()
		}
	}
	next.QUIC = nil
	if ep.QUICAddr != "" {
		q := QUIC{}
		if c.QUIC != nil {
			q = *c.QUIC
		}
		q.Addr, q.KnockKey = ep.QUICAddr, inv.KnockKey
		next.QUIC = &q
	}
	next.WS = nil
	if ep.WSURL != "" {
		w := WS{}
		if c.WS != nil {
			w = *c.WS
		}
		w.URL, w.PinOuter = ep.WSURL, ep.PinOuter
		next.WS = &w
	}
	key, pub := "", ""
	switch {
	case c.Mamba != nil:
		key, pub = c.Mamba.Key, c.Mamba.Pub
	case c.Cobra != nil:
		key, pub = c.Cobra.Key, c.Cobra.Pub
	case c.Krait != nil:
		key, pub = c.Krait.Key, c.Krait.Pub
	}
	next.Mamba = nil
	if ep.MambaAddr != "" && key != "" && inv.MambaKey != "" {
		m := Mamba{}
		if c.Mamba != nil {
			m = *c.Mamba
		}
		m.Addr, m.ServerKey, m.Key, m.Pub = ep.MambaAddr, inv.MambaKey, key, pub
		next.Mamba = &m
	}
	next.Krait = nil
	if ep.KraitMeet != "" && key != "" && inv.MambaKey != "" {
		k := Krait{}
		if c.Krait != nil {
			k = *c.Krait
		}
		k.Meet, k.Room, k.STUN = ep.KraitMeet, ep.KraitRoom, ep.KraitSTUN
		k.ServerKey, k.Key, k.Pub = "", "", ""
		if next.Mamba == nil {
			k.ServerKey, k.Key, k.Pub = inv.MambaKey, key, pub
		}
		next.Krait = &k
	}
	next.Cobra = nil
	if ep.CobraAddr != "" && key != "" && inv.MambaKey != "" {
		k := Cobra{}
		if c.Cobra != nil {
			k = *c.Cobra
		}
		k.Addr = ep.CobraAddr
		k.ServerKey, k.Key, k.Pub = "", "", ""
		if next.Mamba == nil {
			k.ServerKey, k.Key, k.Pub = inv.MambaKey, key, pub
		}
		next.Cobra = &k
	}
	if len(c.Transports) > 0 {
		had, offered := c.Offered(), next.Offered()
		var order []string
		for _, t := range c.Transports {
			if t = canonical(t); slices.Contains(offered, t) && !slices.Contains(order, t) {
				order = append(order, t)
			}
		}
		if len(c.Transports) > 1 {
			for _, t := range append(slices.Clone(ep.Order), Protocols...) {
				if t = canonical(t); slices.Contains(offered, t) && !slices.Contains(had, t) && !slices.Contains(order, t) {
					order = append(order, t)
				}
			}
		}
		next.Transports = order // empty: every configured one
	}
	if _, _, err := next.build(); err != nil {
		return false, fmt.Errorf("the server's new invite leaves this device no way in: %w", err)
	}
	if next.Text() == c.Text() {
		return false, nil
	}
	*c = next
	return true, nil
}
