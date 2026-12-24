package mitm

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Ask sends a DNS query ("udp" or "tcp") the way the intercepted
// connection's own lookup of the site goes, and returns the answer; nil:
// there was none. It is asked over TCP only when the answer over UDP was
// cut short: where UDP may fail and TCP work, it has to try both by itself.
type Ask func(ctx context.Context, network string, q []byte) []byte

const (
	// LookupTimeout is how long LookupECH may take.
	LookupTimeout = 2 * time.Second
	// MinTTL is how long a configuration is kept at least: also what a
	// site sent in place of an old one.
	MinTTL = time.Minute
	// RejectedTTL is how long a site that turned ECH down is taken to
	// have none.
	RejectedTTL    = time.Hour
	echMaxTTL      = time.Hour
	echNegativeTTL = 5 * time.Minute
	echCacheMax    = 2048
	echAgainFor    = 24 * time.Hour
)

type echEntry struct {
	cfg []byte // ECHConfigList; nil: the site publishes none
	exp time.Time
	// last is until when cfg serves if the site cannot be looked up.
	last time.Time
}

// ECHCache keeps the sites' configurations. The zero value is ready.
type ECHCache struct {
	mu sync.Mutex
	m  map[string]echEntry
}

// Get returns a site's ECHConfigList, nil if it publishes none. known: it
// was looked up not long ago.
func (c *ECHCache) Get(name string, now time.Time) (cfg []byte, known bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[name]
	if !ok || !now.Before(e.exp) {
		return nil, false
	}
	return e.cfg, true
}

// Again returns the ECHConfigList that a site had until lately, for when it
// cannot be looked up, and keeps it for ttl more. A site that has a newer one
// says so when it is used. nil: there was none, or it is too long ago.
func (c *ECHCache) Again(name string, ttl time.Duration, now time.Time) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[name]
	if !ok || !now.Before(e.last) {
		return nil
	}
	e.exp = now.Add(ttl)
	c.m[name] = e
	return e.cfg
}

// Put keeps what is known of a site for ttl.
func (c *ECHCache) Put(name string, cfg []byte, ttl time.Duration, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]echEntry{}
	}
	if len(c.m) >= echCacheMax {
		for k, e := range c.m {
			if !now.Before(e.exp) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= echCacheMax {
			c.m = map[string]echEntry{}
		}
	}
	c.m[name] = echEntry{cfg: cfg, exp: now.Add(ttl), last: now.Add(ttl + echAgainFor)}
}

// LookupECH asks for name's HTTPS record (RFC 9460) and returns the ECHConfigList of its "ech" parameter (nil if there is none)
// with the record's TTL. Alias records (priority 0) are followed once.
func LookupECH(ctx context.Context, ask Ask, name string) ([]byte, time.Duration, error) {
	target := name
	for hop := 0; hop < 2; hop++ {
		msg, err := queryHTTPS(ctx, ask, target)
		if err != nil {
			return nil, 0, err
		}
		cfg, ttl, alias, err := echFromAnswer(msg)
		if err != nil {
			return nil, 0, err
		}
		if alias == "" || cfg != nil {
			return cfg, ttl, nil
		}
		target = alias
	}
	return nil, echNegativeTTL, nil
}

func queryHTTPS(ctx context.Context, ask Ask, name string) ([]byte, error) {
	qn, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, err
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: qn, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	q, err := b.Finish()
	if err != nil {
		return nil, err
	}
	resp, truncated, err := checked(ask(ctx, "udp", q), id)
	if err != nil {
		return nil, err
	}
	if truncated {
		resp, _, err = checked(ask(ctx, "tcp", q), id)
	}
	return resp, err
}

// checked is the answer, if it is one to the query id.
func checked(resp []byte, id uint16) (_ []byte, truncated bool, _ error) {
	if resp == nil {
		return nil, false, errors.New("no answer")
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil, false, err
	}
	if h.ID != id || !h.Response {
		return nil, false, errors.New("the answer does not match the question")
	}
	return resp, h.Truncated, nil
}

// on443 reports whether a record is of a service on port 443.
func on443(r *dnsmessage.SVCBResource) bool {
	port, ok := r.GetParam(dnsmessage.SVCParamPort)
	return !ok || len(port) == 2 && binary.BigEndian.Uint16(port) == 443
}

// echFromAnswer reads the HTTPS records of a DNS answer.
func echFromAnswer(msg []byte) (cfg []byte, ttl time.Duration, alias string, err error) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return nil, 0, "", err
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return nil, 0, "", fmt.Errorf("the answer was %v", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, "", err
	}
	ttl = echNegativeTTL
	for {
		rh, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return nil, 0, "", err
		}
		if rh.Type != dnsmessage.TypeHTTPS {
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, "", err
			}
			continue
		}
		r, err := p.HTTPSResource()
		if err != nil {
			return nil, 0, "", err
		}
		if r.Priority == 0 { // AliasMode
			if alias == "" {
				alias = strings.TrimSuffix(r.Target.String(), ".")
			}
			continue
		}
		if !on443(&r.SVCBResource) {
			continue // a service on another port: not what port 443 connections reach
		}
		if v, ok := r.GetParam(dnsmessage.SVCParamECH); ok && len(v) > 0 && cfg == nil {
			cfg = append([]byte(nil), v...)
			ttl = time.Duration(rh.TTL) * time.Second
		}
	}
	if cfg != nil {
		if ttl < MinTTL {
			ttl = MinTTL
		} else if ttl > echMaxTTL {
			ttl = echMaxTTL
		}
	}
	return cfg, ttl, alias, nil
}
