// Package snakeypair pairs by icons (snakey-protocol snakey/pair): a device
// joins a server that waits for one ("Pair a device" on a router or a
// computer, "snakey device pair"), or this side is the one that waits. The
// waiting side shows 5 coloured icons, the person enters them on the device,
// and the invite crosses over. With a side of an older version both show the
// same 7 icons without colours and the person confirms on both. The apps draw
// the icons from their numbers (0-63, order fixed by snakey/pair/icons).
package snakeypair

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Prefix starts the text of a server's QR code.
const Prefix = "snakey-pair:"

// ControlPrefix is Prefix of a computer that waits for a device that
// may manage it (pair.Control).
const ControlPrefix = "snake-control:"

// SyncPrefix is Prefix of one that waits for a device that may sync through it
// (pair.Sync).
const SyncPrefix = "snake-sync:"

// nameOf is what the side that waits is called in messages.
func nameOf(k *pair.Kind) string {
	switch k {
	case pair.Control:
		return "computer"
	case pair.Sync:
		return "home device"
	case pair.SyncKey:
		return "other device"
	}
	return "server"
}

func prefixOf(k *pair.Kind) string {
	switch k {
	case pair.Control:
		return ControlPrefix
	case pair.Sync:
		return SyncPrefix
	}
	return Prefix
}

// greetWait is how long the key agreement may take. The person has not been
// asked anything yet: a side that does not answer ends it soon.
const greetWait = 15 * time.Second

// confirmWait is how long comparing icons may take once connected.
const confirmWait = 5 * time.Minute

// addWait is how long the other side may take to add this device once
// the icons have proven it: longer than starting its servers again may
// take, so that it does not list a device that has given up.
const addWait = 2 * time.Minute

// EntryCount is how many icons the person enters.
const EntryCount = pair.EntryCount

// Icon is one icon to compare: its number and name.
type Icon struct {
	N    int    `json:"n"`
	Name string `json:"name"`
}

// ColorIcon is one icon to enter: its number, colour (0-4, in the order of
// pair.ColorNames) and the name of both, such as "Red Key".
type ColorIcon struct {
	N     int    `json:"n"`
	Color int    `json:"color"`
	Name  string `json:"name,omitempty"`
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

// FindSyncHomes lists home devices waiting for a device that may sync through
// them.
func FindSyncHomes(ctx context.Context, wait time.Duration) []Nearby {
	return findNearby(ctx, pair.Sync, wait)
}

// browse is (*pair.Kind).Browse; tests put a stand-in here.
var browse = (*pair.Kind).Browse

// sendWait is how long sending the question may take, on top of the wait
// for answers.
var sendWait = time.Second

// searches holds a place for each search under way, also for one whose
// sending is still held up after findNearby gave up on it.
var searches = make(chan struct{}, 8)

// findNearby ends in time also when the system holds up the sending (a
// firewall that asks the person first): Browse limits only the wait for
// answers. The search it gave up on ends by itself once the system lets go.
func findNearby(ctx context.Context, kind *pair.Kind, wait time.Duration) []Nearby {
	out := []Nearby{}
	select {
	case searches <- struct{}{}:
	default:
		// No faster than a search, for an app that asks again at once.
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
		return out
	}
	search, answers := browse, make(chan []pair.Found, 1)
	go func() {
		defer func() { <-searches }()
		found, _ := search(kind, ctx, wait)
		answers <- found
	}()
	late := time.NewTimer(wait + sendWait)
	defer late.Stop()
	var found []pair.Found
	select {
	case found = <-answers:
	case <-late.C:
	}
	for _, f := range found {
		out = append(out, Nearby{Name: f.Name, Addr: f.Addr.String()})
	}
	return out
}

// ErrNoTarget says that nothing was typed to connect to.
var ErrNoTarget = errors.New("enter the server's address, or scan its QR code")

// Targets turns what the person typed (an address, host:port, or a
// snakey-pair: line from a QR code) into addresses to try, in order.
func Targets(s string) ([]string, error) { return pairTargets(pair.Tunnel, s) }

func pairTargets(kind *pair.Kind, s string) ([]string, error) {
	s = strings.TrimSpace(s)
	uses := map[*pair.Kind]string{pair.Tunnel: "connecting through a server", pair.Control: "managing a computer", pair.Sync: "syncing through a home device"}
	for k, use := range uses {
		if k != kind && strings.HasPrefix(s, prefixOf(k)) {
			return nil, fmt.Errorf("this code is for %s, not for %s", use, uses[kind])
		}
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
	switch {
	case len(out) > 0:
	case kind == pair.Tunnel:
		return nil, ErrNoTarget
	default:
		return nil, fmt.Errorf("enter the %s's address, or scan its QR code", nameOf(kind))
	}
	return out, nil
}

// Joining is one pairing in progress.
type Joining struct {
	ID string `json:"id"`
	// Enter says that the server shows icons to enter here (Verdict.Entered).
	Enter bool `json:"enter,omitempty"`
	// Icons are the icons to compare otherwise (Answer).
	Icons []Icon `json:"icons"`

	s    *pair.Session
	name string
	keys *snakeyconf.Keys
	once sync.Once
	// other is what the other side is called in messages, host where it
	// was reached.
	other, host string
	// self is what this side is called in messages.
	self string
}

// JoinOptions say how to join a waiting side.
type JoinOptions struct {
	// Name is what this device asks to be listed as.
	Name string
	// Self is what this side is called in messages ("" : device).
	Self string
	// Enter says that the person can enter coloured icons here. Without
	// it (an app from before that) icons are compared.
	Enter bool
	// Dial connects; nil uses a plain dial.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
}

// Join connects to a waiting server and runs the key agreement.
func Join(ctx context.Context, where string, o JoinOptions) (*Joining, error) {
	return join(ctx, pair.Tunnel, where, o)
}

// JoinControl is Join with a computer that waits for a device that may
// manage it; AnswerControl finishes it.
func JoinControl(ctx context.Context, where string, o JoinOptions) (*Joining, error) {
	return join(ctx, pair.Control, where, o)
}

// JoinSync is Join with a home device that waits for one that may sync through
// it; AnswerControl finishes it. Icons are always entered.
func JoinSync(ctx context.Context, where string, o JoinOptions) (*Joining, error) {
	o.Enter = true
	return join(ctx, pair.Sync, where, o)
}

// JoinSyncKey is Join with a device that hands over the key of the sync, by
// o.Dial (the home device joins the two); AnswerControl finishes it, and its
// Ticket is the key. Icons are always entered.
func JoinSyncKey(ctx context.Context, o JoinOptions) (*Joining, error) {
	o.Enter = true
	return joinAt(ctx, pair.SyncKey, []string{""}, o)
}

func join(ctx context.Context, kind *pair.Kind, where string, o JoinOptions) (*Joining, error) {
	targets, err := pairTargets(kind, where)
	if err != nil {
		return nil, err
	}
	return joinAt(ctx, kind, targets, o)
}

func joinAt(ctx context.Context, kind *pair.Kind, targets []string, o JoinOptions) (*Joining, error) {
	other := nameOf(kind)
	name, dial := strings.TrimSpace(o.Name), o.Dial
	if name == "" {
		return nil, errors.New("the device needs a name")
	}
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	keys, err := snakeyconf.NewKeys(name)
	if err != nil {
		return nil, err
	}
	if kind != pair.Tunnel {
		keys.MambaPub = "" // only tunnels use it
	}
	self := cmp.Or(o.Self, "device")

	var host string
	var unreached error // the last try did not even connect
	// Called a second time for a server of an older version: at the address
	// that answered.
	connect := func() (net.Conn, error) {
		unreached = nil
		lastErr := errors.New("no address")
		for _, t := range targets {
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			conn, err := dial(dctx, t)
			cancel()
			if err == nil {
				host, _, _ = net.SplitHostPort(t)
				targets = []string{t}
				conn.SetDeadline(time.Now().Add(greetWait))
				return conn, nil
			}
			lastErr = err
		}
		unreached = fmt.Errorf("cannot reach the %s (does it wait for a device?): %w", other, lastErr)
		return nil, unreached
	}
	// The key agreement counts towards ctx too: an address that accepts
	// but says nothing must not hold the call.
	s, err := kind.Connect(ctx, connect, o.Enter)
	if err != nil && unreached != nil {
		return nil, unreached
	}
	if errors.Is(err, os.ErrDeadlineExceeded) || ctx.Err() != nil && err != nil {
		return nil, fmt.Errorf("the %s did not answer in time", other)
	}
	if err != nil {
		return nil, err
	}
	id := make([]byte, 8)
	rand.Read(id)
	j := &Joining{ID: hex.EncodeToString(id), Enter: s.Entering, Icons: []Icon{}, s: s, name: name, keys: keys, other: other, host: host, self: self}
	if j.Enter {
		s.SetDeadline(time.Now().Add(MaxWait)) // the other side waits no longer
	} else {
		s.SetDeadline(time.Now().Add(confirmWait))
		j.Icons = IconsOf(s.Icons)
	}
	return j, nil
}

// Paired is what a finished pairing gives: the tunnel's configuration
// and the name the server listed this device under.
type Paired struct {
	Conf *snakeyconf.Conf
	// Listed is the name the server added this device under.
	Listed string
}

// Verdict is what the person did with the icons: entered those the other
// side shows (Joining.Enter), or compared.
type Verdict struct {
	Entered []ColorIcon `json:"entered"`
	Match   bool        `json:"match"`
}

// Answer passes the person's verdict. If it proves right it sends this
// device's public keys and returns the new tunnel's configuration. It can
// be called once.
func (j *Joining) Answer(v Verdict) (Paired, error) {
	var res Paired
	err := j.answer(v, func(m pair.Message) error {
		c, err := snakeyconf.Import(m.Invite, j.name, j.keys)
		if err != nil {
			return fmt.Errorf("the server sent a bad invite: %w", err)
		}
		res = Paired{Conf: c, Listed: m.Name}
		return nil
	})
	return res, err
}

// PairedControl is what a finished JoinControl or JoinSync gives: this
// device's key for that computer, what the computer sent (control.Ticket) and the
// host it was reached at. Of JoinSyncKey only the Ticket means anything.
type PairedControl struct {
	Cert, Key, Ticket, Host string
}

// AnswerControl is Answer for JoinControl, JoinSync and JoinSyncKey.
func (j *Joining) AnswerControl(v Verdict) (PairedControl, error) {
	var res PairedControl
	err := j.answer(v, func(m pair.Message) error {
		res = PairedControl{Cert: j.keys.Cert, Key: j.keys.Key, Ticket: m.Invite, Host: j.host}
		return nil
	})
	return res, err
}

func (j *Joining) answer(v Verdict, done func(pair.Message) error) error {
	err := errors.New("this pairing is over: start again")
	j.once.Do(func() {
		defer j.s.Close()
		if err = j.prove(v); err != nil {
			return
		}
		if e := j.s.Send(pair.Message{Type: pair.Match, Device: &pair.Device{Name: j.name, Pin: j.keys.Pin, MambaKey: j.keys.MambaPub}}); e != nil {
			err = fmt.Errorf("the %s went away", j.other)
			return
		}
		m, e := j.s.Recv()
		if e != nil {
			err = fmt.Errorf("the %s went away before it confirmed", j.other)
			return
		}
		if m.Type != pair.Match {
			err = fmt.Errorf("the %s did not add this %s", j.other, j.self)
			if m.Error != "" {
				err = fmt.Errorf("the %s did not add this %s: %s", j.other, j.self, m.Error)
			}
			return
		}
		err = done(m)
	})
	return err
}

// prove settles the icons: nil once the link is known to lead to the
// other side the person sees.
func (j *Joining) prove(v Verdict) error {
	if !j.Enter {
		if !v.Match {
			j.s.Send(pair.Message{Type: pair.NoMatch, Error: "the " + j.self + "'s owner said the icons differ"})
			return errors.New("the icons differ, so someone may be in between: stopped")
		}
		return nil
	}
	if len(v.Entered) == 0 {
		return errors.New("pairing stopped") // the other side goes on waiting
	}
	var icons pair.Entered
	if len(v.Entered) != len(icons) {
		return fmt.Errorf("enter all %d icons: start again", len(icons))
	}
	for i, c := range v.Entered {
		icons[i] = pair.ColorIcon{Icon: c.N, Color: c.Color}
	}
	j.s.SetDeadline(time.Now().Add(finishWait))
	switch err := j.s.Enter(icons); {
	case err == nil:
		j.s.SetDeadline(time.Now().Add(addWait))
		return nil
	case errors.Is(err, pair.ErrWrongIcons):
		return fmt.Errorf("the icons differ from those of the %s: start again there and enter its new ones. If it still shows the same icons, something else answered in its place: pair on a network you trust", j.other)
	default:
		return fmt.Errorf("the connection to the %s ended: connect again, and if it no longer waits, start again there", j.other)
	}
}

// Cancel stops the pairing.
func (j *Joining) Cancel() {
	j.once.Do(func() { j.s.Close() })
}
