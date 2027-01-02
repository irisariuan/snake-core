package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/config"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
)

// Connections that Snake opens in the name of an app, for a request that the
// person sends again (mitm.Way). They go exactly the way of one that the app
// itself opens now: the name is looked up as for it, and the connection is
// decided, opened, counted and listed by tcp. Only interception leaves them
// alone, as Snake itself is at this end.

var errOwnAddress = errors.New("this address is Snake's own")

// againTries is how many addresses of a site are tried.
const againTries = 3

// Asker implements mitm.Way.
func (e *Engine) Asker(app config.App, name string) mitm.Ask { return e.askFor(app, name) }

// Dial implements mitm.Way.
func (e *Engine) Dial(ctx context.Context, app config.App, name string, port uint16) (net.Conn, mitm.Led, error) {
	if app.Device != "" {
		return nil, mitm.Led{}, errors.New("requests of other devices are not sent from here")
	}
	return e.dialTo(ctx, app, name, port, func(netip.Addr) error { return nil })
}

// dialTo is Dial to addresses that may be used.
func (e *Engine) dialTo(ctx context.Context, app config.App, name string, port uint16, may func(netip.Addr) error) (net.Conn, mitm.Led, error) {
	name = cleanName(name)
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(name); err == nil {
		addrs = []netip.Addr{a.Unmap()}
		name = addrs[0].String()
	}
	var failed error
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		if typ == dnsmessage.TypeAAAA && len(addrs) > 0 {
			break
		}
		if len(addrs) == 0 {
			var err error
			if addrs, err = e.addrsOf(ctx, app, name, typ); err != nil {
				failed = cmpErr(failed, err)
			}
		}
		for i, a := range addrs {
			if i == againTries || ctx.Err() != nil {
				break
			}
			if err := may(a); err != nil {
				failed = cmpErr(failed, err)
				continue
			}
			dst := netip.AddrPortFrom(a, port)
			// An address that was typed says no name: as for the app's own.
			chain, shared := e.names.getNamed(a, name), false
			if a.String() == name {
				chain, shared = e.namesOf(app, "tcp", dst)
			}
			c, led, err := e.dialAs(ctx, app, chain, shared, dst)
			if err == nil {
				return c, led, nil
			}
			failed = cmpErr(failed, err)
		}
	}
	if failed == nil {
		if failed = ctx.Err(); failed == nil {
			failed = fmt.Errorf("%s has no address", name)
		}
	}
	return nil, mitm.Led{}, failed
}

// addrsOf looks name up as app would.
func (e *Engine) addrsOf(ctx context.Context, app config.App, name string, typ dnsmessage.Type) ([]netip.Addr, error) {
	server, ok := e.names.resolverOf(name)
	if !ok && e.real != nil {
		if all := e.real(); len(all) > 0 {
			server = netip.AddrPortFrom(all[0].Unmap(), 53)
		}
	}
	if !server.IsValid() {
		return nil, errors.New("this network has no resolver")
	}
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, fmt.Errorf("%s is no name of a site", name)
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	q, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		return nil, err
	}
	resp, rec := e.answer(asOwn(ctx), app, server, "udp", q)
	if resp != nil {
		var p dnsmessage.Parser
		if h, err := p.Start(resp); err == nil && h.Truncated {
			resp, rec = e.answer(asOwn(ctx), app, server, "tcp", q)
		}
	}
	if resp == nil {
		return nil, fmt.Errorf("%s could not be looked up: %s", name, rec.Error)
	}
	a, ok := parseAnswer(resp)
	if !ok || len(a.addrs) == 0 {
		if rec.Via == "block" {
			return nil, refusedBy(rec)
		}
		return nil, nil
	}
	return a.addrs, nil
}

// dialAs has tcp carry a connection of app to a site known by the names in
// chain (shared: see namesFor), and returns its other end and
// where a rule led it. It is planned now, also where one of the app is
// replaced that began long ago.
func (e *Engine) dialAs(ctx context.Context, app config.App, chain []string, shared bool, dst netip.AddrPort) (net.Conn, mitm.Led, error) {
	if real, ok := e.resolver(dst); !ok || real != dst || dst.Port() == 53 {
		return nil, mitm.Led{}, errOwnAddress
	}
	return e.dialVia(ctx, app, chain, shared, "", dst)
}

// dialVia is dialAs to the site into instead, if that is set (elsewhere.go).
func (e *Engine) dialVia(ctx context.Context, app config.App, chain []string, shared bool, into string, dst netip.AddrPort) (net.Conn, mitm.Led, error) {
	e.rmu.Lock()
	since := e.rseq
	e.rmu.Unlock()
	var led mitm.Led // written before tcp says that it did not refuse
	near, far := net.Pipe()
	// What tcp answers: nil, or that it refused.
	said := make(chan bool, 1)
	var once sync.Once
	say := func(ok bool) { once.Do(func() { said <- ok }) }
	go func() {
		defer say(false)
		defer far.Close()
		// A refusal is said at the end, when the record tells why.
		e.carry(app, chain, shared, &led, into, dst, func() (net.Conn, error) { say(true); return far, nil }, func() {})
	}()
	select {
	case <-ctx.Done():
		near.Close()
		return nil, mitm.Led{}, ctx.Err()
	case ok := <-said:
		if ok {
			return near, led, nil
		}
	}
	near.Close()
	return nil, mitm.Led{}, e.whyNot(app, dst.String(), since)
}

// recordOf is the newest record of a connection of app to dst.
func (e *Engine) recordOf(app config.App, dst string, since uint64) (rec Record, ok bool) {
	e.rmu.Lock()
	defer e.rmu.Unlock()
	for _, r := range e.recs {
		if r.seq > since && r.seq >= rec.seq && !r.Lookup && r.Dst == dst && r.App.ID == app.ID && r.App.Path == app.Path {
			rec, ok = r, true
		}
	}
	return rec, ok
}

func (e *Engine) whyNot(app config.App, dst string, since uint64) error {
	rec, ok := e.recordOf(app, dst, since)
	switch {
	case !ok:
		return errors.New("the connection was refused")
	case rec.Error != "":
		return errors.New(rec.Error)
	}
	return refusedBy(rec)
}

func refusedBy(rec Record) error {
	if rec.Error != "" {
		return errors.New(rec.Error)
	}
	if n := rec.Verdict.PolicyName; n != "" {
		return fmt.Errorf("the policy %q blocks this site", n)
	}
	return errors.New("this site is blocked")
}
