package snakeyconf

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// InvitePrefix starts an invite: everything a device needs to know about a
// server, as one line to copy. It holds the knock key and the WebSocket
// path, so it is a secret, but it holds no private key and is the same for
// every device.
const InvitePrefix = "snakey-invite:"

// Invite is the content of an invite line.
type Invite struct {
	Version   int    `json:"v"`
	ServerPin string `json:"server_pin"`
	KnockKey  string `json:"knock_key,omitempty"`
	// MambaKey is the server's Mamba public key, for Mamba, Cobra and
	// Krait.
	MambaKey  string    `json:"mamba_key,omitempty"`
	Endpoints Endpoints `json:"endpoints"`
}

// Endpoints is how devices reach a server.
type Endpoints struct {
	// QUICAddr is the host:port devices dial for the fast path.
	QUICAddr string `json:"quic_addr,omitempty"`
	// MambaAddr is the host:port devices dial for Mamba.
	MambaAddr string `json:"mamba_addr,omitempty"`
	// CobraAddr is the host:port devices dial for Cobra (TCP). Cobra
	// uses the Mamba keys.
	CobraAddr string `json:"cobra_addr,omitempty"`
	// WSURL is the WebSocket URL devices dial.
	WSURL string `json:"ws_url,omitempty"`
	// PinOuter is set when the WebSocket's outer TLS uses the server's
	// own key (no CDN).
	PinOuter bool `json:"pin_outer,omitempty"`
	// KraitMeet, KraitRoom and KraitSTUN are where devices find the
	// server without an open port.
	KraitMeet string   `json:"krait_meet,omitempty"`
	KraitRoom string   `json:"krait_room,omitempty"`
	KraitSTUN []string `json:"krait_stun,omitempty"`
	// Partial: the invite does not name every protocol the server has. A
	// server that knows no address of its own names only Krait; a device
	// that has the others keeps them.
	Partial bool `json:"partial,omitempty"`
	// Order is the transport order written into device configs.
	Order []string `json:"order"`
}

// VersionError says that an invite has a version this package cannot read.
type VersionError struct{ Version int }

func (e VersionError) Error() string {
	return fmt.Sprintf("this invite is version %d; this app understands version 1", e.Version)
}

// String is the invite as one line to copy.
func (i Invite) String() string {
	b, _ := json.Marshal(i)
	return InvitePrefix + base64.RawURLEncoding.EncodeToString(b)
}

// IsInvite reports whether text looks like an invite.
func IsInvite(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(text), InvitePrefix)
}

// ParseInvite reads an invite line. It does not check the server's keys
// and addresses; Conf.Dialer does.
func ParseInvite(line string) (Invite, error) {
	var inv Invite
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), InvitePrefix)
	if !ok {
		return inv, errors.New("an invite starts with " + InvitePrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || json.Unmarshal(raw, &inv) != nil {
		return Invite{}, errors.New("the invite is damaged; copy the whole line")
	}
	if inv.Version != 1 {
		return Invite{}, VersionError{inv.Version}
	}
	return inv, nil
}
