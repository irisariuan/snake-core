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
	found, _ := pair.Browse(ctx, wait)
	out := []Nearby{}
	for _, f := range found {
		out = append(out, Nearby{Name: f.Name, Addr: f.Addr.String()})
	}
	return out
}

// PairTargets turns what the person typed (an address, host:port, or a
// snakey-pair: line from a QR code) into addresses to try, in order.
func PairTargets(s string) ([]string, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), PairPrefix)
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
}

// Join connects to a waiting server and runs the key agreement. dial nil
// uses a plain dial.
func Join(ctx context.Context, where, name string, dial func(ctx context.Context, addr string) (net.Conn, error)) (*Joining, error) {
	targets, err := PairTargets(where)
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
	priv, pub, err := mamba.GenerateKey()
	if err != nil {
		return nil, err
	}
	k.cert, k.key, k.pin, k.mambaPriv, k.mambaPub = string(certPEM), string(keyPEM), pin, priv, pub.String()

	var conn net.Conn
	lastErr := errors.New("no address")
	for _, t := range targets {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, lastErr = dial(dctx, t)
		cancel()
		if lastErr == nil {
			break
		}
	}
	if conn == nil {
		return nil, fmt.Errorf("cannot reach the server (does it wait for a device?): %w", lastErr)
	}
	conn.SetDeadline(time.Now().Add(pairConfirm))
	s, err := pair.Dial(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	id := make([]byte, 8)
	rand.Read(id)
	j := &Joining{ID: hex.EncodeToString(id), s: s, conn: conn, name: name, keys: k}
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
	err := errors.New("this pairing is over: start again")
	j.once.Do(func() {
		defer j.conn.Close()
		if !match {
			j.s.Send(pair.Message{Type: pair.NoMatch, Error: "the device's owner said the icons differ"})
			err = errors.New("the icons differ, so someone may be in between: stopped")
			return
		}
		if e := j.s.Send(pair.Message{Type: pair.Match, Device: &pair.Device{Name: j.name, Pin: j.keys.pin, MambaKey: j.keys.mambaPub}}); e != nil {
			err = errors.New("the server went away")
			return
		}
		m, e := j.s.Recv()
		if e != nil {
			err = errors.New("the server went away before it confirmed")
			return
		}
		if m.Type != pair.Match {
			err = errors.New("the server did not add this device")
			if m.Error != "" {
				err = errors.New("the server did not add this device: " + m.Error)
			}
			return
		}
		c, e := importWith(m.Invite, j.name, &j.keys)
		if e != nil {
			err = fmt.Errorf("the server sent a bad invite: %w", e)
			return
		}
		res, err = Paired{Conf: c, Listed: m.Name}, nil
	})
	return res, err
}

// Cancel stops the pairing.
func (j *Joining) Cancel() {
	j.once.Do(func() { j.conn.Close() })
}
