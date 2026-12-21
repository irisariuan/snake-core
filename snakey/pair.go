package snakey

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Pairing by matching icons (snakey-protocol snakey/pair): this device
// joins a server that waits for a device ("Pair a device" on a router,
// "snakey device pair"). Both show the same 7 icons; the person confirms
// on both, and the server hands over its invite. The apps draw the icons
// from their numbers (0-63, order fixed by snakey/pair/icons).

// PairPrefix starts the text of a server's QR code.
const PairPrefix = "snakey-pair:"

// ControlPrefix is PairPrefix of a computer that waits for a device that
// may manage it (pair.Control).
const ControlPrefix = "snake-control:"

func prefixOf(k *pair.Kind) string {
	if k == pair.Control {
		return ControlPrefix
	}
	return PairPrefix
}

// pairConfirm is how long one pairing may take once connected.
const pairConfirm = 5 * time.Minute

// PairIcon is one icon: its number and name.
type PairIcon struct {
	N    int    `json:"n"`
	Name string `json:"name"`
}

// Nearby is a server waiting for a device on the local network.
type Nearby struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
}

// FindNearby lists servers waiting for a device on the local networks.
func FindNearby(ctx context.Context, wait time.Duration) []Nearby {
	return findNearby(ctx, pair.Tunnel, wait)
}

// FindComputers lists computers waiting for a device that may manage
// them.
func FindComputers(ctx context.Context, wait time.Duration) []Nearby {
	return findNearby(ctx, pair.Control, wait)
}

func findNearby(ctx context.Context, kind *pair.Kind, wait time.Duration) []Nearby {
	found, _ := kind.Browse(ctx, wait)
	out := []Nearby{}
	for _, f := range found {
		out = append(out, Nearby{Name: f.Name, Addr: f.Addr.String()})
	}
	return out
}

// PairTargets turns what the person typed (an address, host:port, or a
// snakey-pair: line from a QR code) into addresses to try, in order.
func PairTargets(s string) ([]string, error) { return pairTargets(pair.Tunnel, s) }

func pairTargets(kind *pair.Kind, s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if kind == pair.Control && strings.HasPrefix(s, PairPrefix) {
		return nil, errors.New("this code is for connecting through a server, not for managing a computer")
	}
	if kind != pair.Control && strings.HasPrefix(s, ControlPrefix) {
		return nil, errors.New("this code is for managing a computer, not for connecting through a server")
	}
	s = strings.TrimPrefix(s, prefixOf(kind))
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(part); err != nil {
			part = net.JoinHostPort(strings.Trim(part, "[]"), strconv.Itoa(pair.Port))
		}
		out = append(out, part)
	}
	if len(out) == 0 && kind == pair.Control {
		return nil, errors.New("enter the computer's address, or scan its QR code")
	}
	if len(out) == 0 {
		return nil, errors.New("enter the server's address, or scan its QR code")
	}
	return out, nil
}

type deviceKeys struct {
	cert, key, pin string
	mambaPriv      mamba.Key
	mambaPub       string
}

// Joining is one pairing in progress.
type Joining struct {
	ID    string     `json:"id"`
	Icons []PairIcon `json:"icons"`

	s    *pair.Session
	conn net.Conn
	name string
	keys deviceKeys
	once sync.Once
	// other is what the other side is called in messages, host where it
	// was reached.
	other, host string
}

// Join connects to a waiting server and runs the key agreement. dial nil
// uses a plain dial.
func Join(ctx context.Context, where, name string, dial func(ctx context.Context, addr string) (net.Conn, error)) (*Joining, error) {
	return join(ctx, pair.Tunnel, where, name, dial)
}

// JoinControl is Join with a computer that waits for a device that may
// manage it; AnswerControl finishes it.
func JoinControl(ctx context.Context, where, name string, dial func(ctx context.Context, addr string) (net.Conn, error)) (*Joining, error) {
	return join(ctx, pair.Control, where, name, dial)
}

func join(ctx context.Context, kind *pair.Kind, where, name string, dial func(ctx context.Context, addr string) (net.Conn, error)) (*Joining, error) {
	other := "server"
	if kind == pair.Control {
		other = "computer"
	}
	targets, err := pairTargets(kind, where)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("the device needs a name")
	}
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	var k deviceKeys
	certPEM, keyPEM, pin, err := auth.GenerateIdentity(name)
	if err != nil {
		return nil, err
	}
	k.cert, k.key, k.pin = string(certPEM), string(keyPEM), pin
	if kind == pair.Tunnel {
		priv, pub, err := mamba.GenerateKey()
		if err != nil {
			return nil, err
		}
		k.mambaPriv, k.mambaPub = priv, pub.String()
	}

	var conn net.Conn
	var host string
	lastErr := errors.New("no address")
	for _, t := range targets {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, lastErr = dial(dctx, t)
		cancel()
		if lastErr == nil {
			host, _, _ = net.SplitHostPort(t)
			break
		}
	}
	if conn == nil {
		return nil, fmt.Errorf("cannot reach the %s (does it wait for a device?): %w", other, lastErr)
	}
	// The key agreement counts towards ctx too: an address that accepts
	// but says nothing must not hold the call.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(pairConfirm))
	s, err := kind.Dial(conn)
	if !stop() && ctx.Err() != nil {
		return nil, fmt.Errorf("the %s did not answer in time", other)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	id := make([]byte, 8)
	rand.Read(id)
	j := &Joining{ID: hex.EncodeToString(id), s: s, conn: conn, name: name, keys: k, other: other, host: host}
	for _, n := range s.Icons {
		j.Icons = append(j.Icons, PairIcon{N: n, Name: pair.IconName(n)})
	}
	return j, nil
}

// Paired is what a finished pairing gives: the tunnel's configuration
// and the name the server listed this device under.
type Paired struct {
	Conf *Conf
	// Listed is the name the server added this device under.
	Listed string
}

// Answer passes the person's verdict on the icons. On a match it sends
// this device's public keys, waits for the server to confirm too, and
// returns the new tunnel's configuration. It can be called once.
func (j *Joining) Answer(match bool) (Paired, error) {
	var res Paired
	err := j.answer(match, func(m pair.Message) error {
		c, err := importWith(m.Invite, j.name, &j.keys)
		if err != nil {
			return fmt.Errorf("the server sent a bad invite: %w", err)
		}
		res = Paired{Conf: c, Listed: m.Name}
		return nil
	})
	return res, err
}

// PairedControl is what a finished JoinControl gives: this device's key
// for that computer, what the computer sent (control.Ticket) and the
// host it was reached at.
type PairedControl struct {
	Cert, Key, Ticket, Host string
}

// AnswerControl is Answer for JoinControl.
func (j *Joining) AnswerControl(match bool) (PairedControl, error) {
	var res PairedControl
	err := j.answer(match, func(m pair.Message) error {
		res = PairedControl{Cert: j.keys.cert, Key: j.keys.key, Ticket: m.Invite, Host: j.host}
		return nil
	})
	return res, err
}

func (j *Joining) answer(match bool, done func(pair.Message) error) error {
	err := errors.New("this pairing is over: start again")
	j.once.Do(func() {
		defer j.conn.Close()
		if !match {
			j.s.Send(pair.Message{Type: pair.NoMatch, Error: "the device's owner said the icons differ"})
			err = errors.New("the icons differ, so someone may be in between: stopped")
			return
		}
		if e := j.s.Send(pair.Message{Type: pair.Match, Device: &pair.Device{Name: j.name, Pin: j.keys.pin, MambaKey: j.keys.mambaPub}}); e != nil {
			err = fmt.Errorf("the %s went away", j.other)
			return
		}
		m, e := j.s.Recv()
		if e != nil {
			err = fmt.Errorf("the %s went away before it confirmed", j.other)
			return
		}
		if m.Type != pair.Match {
			err = fmt.Errorf("the %s did not add this device", j.other)
			if m.Error != "" {
				err = fmt.Errorf("the %s did not add this device: %s", j.other, m.Error)
			}
			return
		}
		err = done(m)
	})
	return err
}

// Cancel stops the pairing.
func (j *Joining) Cancel() {
	j.once.Do(func() { j.conn.Close() })
}
