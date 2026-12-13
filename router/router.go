// Package router talks to the home router's snake daemon in connected
// mode. The router offers two requests that need no token (see the
// snake repository, internal/api/client.go):
//
//	GET  /api/client/hello?nonce=<hex>   who the router is, which policies it offers
//	POST /api/client/flows               "this connection of mine belongs to policy N"
//	GET  /api/client/policies?nonce=<hex> the policies' rules, to copy (newer routers)
//
// policies answers only for a few minutes after the router's owner opens
// copying in the router's web UI ("Let a device copy"); otherwise the
// router refuses and says what to press, and Policies passes that on.
// The answer to hello is signed with the router's key, so the device can
// tell its home network from one that only looks like it.
package router

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/irisariuan/snake-core/tag"
)

// Policy is a policy of the router that devices' apps may choose.
type Policy struct {
	ID      int      `json:"id"`
	Name    string   `json:"name"`
	Tag     int      `json:"tag"` // DSCP value
	Tunnels []string `json:"tunnels"`
	// Restricted: only the devices the policy lists may use it.
	Restricted bool `json:"restricted"`
}

// Info is what the router says about itself.
type Info struct {
	Version     string   `json:"version"`
	Policies    []Policy `json:"policies"`
	Flows       bool     `json:"flows"` // connections can be registered
	FlowSeconds int      `json:"flow_seconds"`
}

// Hello is a verified answer of the router.
type Hello struct {
	Info Info
	// SeenDSCP is the DSCP value the request arrived with at the
	// router, -1 when the router cannot tell.
	SeenDSCP int
	// Key is the router's public key, base64.
	Key string
}

// Dial opens a connection through the real network.
type Dial func(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error)

// Client reaches one router.
type Client struct {
	addr  netip.AddrPort
	dial  Dial
	once  *http.Client // a new connection per request
	keep  *http.Client // connections kept open, for Register
	nonce func() string
}

// New makes a client for the router's snake API at addr.
func New(addr netip.AddrPort, dial Dial) *Client {
	d := func(ctx context.Context, network, _ string) (net.Conn, error) { return dial(ctx, "tcp", addr) }
	return &Client{
		addr: addr, dial: dial,
		once: &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DialContext: d, DisableKeepAlives: true}},
		keep: &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: d, MaxIdleConnsPerHost: 4, IdleConnTimeout: 60 * time.Second}},
		nonce: func() string {
			b := make([]byte, 24)
			rand.Read(b)
			return hex.EncodeToString(b)
		},
	}
}

// Addr is the router's address.
func (c *Client) Addr() netip.AddrPort { return c.addr }

const helloPrefix = "snake-client-hello-v1\n"

// Hello asks the router who it is. With dscp not 0 the request's
// connection carries that DSCP value, and SeenDSCP in the answer tells
// whether it reached the router. The signature is checked; whether the
// key is the expected one is for the caller to decide.
func (c *Client) Hello(ctx context.Context, dscp int) (Hello, error) {
	nonce := c.nonce()
	if dscp != 0 {
		ctx = tag.With(ctx, tag.Mark{DSCP: dscp})
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+c.addr.String()+"/api/client/hello?nonce="+nonce, nil)
	if err != nil {
		return Hello{}, err
	}
	resp, err := c.once.Do(req)
	if err != nil {
		return Hello{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Hello{}, err
	}
	if resp.StatusCode != 200 {
		return Hello{}, fmt.Errorf("the router answered %d", resp.StatusCode)
	}
	var raw struct {
		Info     string `json:"info"`
		SeenDSCP int    `json:"seen_dscp"`
		Key      string `json:"key"`
		Sig      string `json:"sig"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return Hello{}, fmt.Errorf("not a snake router: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(raw.Key)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return Hello{}, errors.New("the router's key is not usable")
	}
	sig, err := base64.StdEncoding.DecodeString(raw.Sig)
	if err != nil || !ed25519.Verify(key, []byte(helloPrefix+nonce+"\n"+strconv.Itoa(raw.SeenDSCP)+"\n"+raw.Info), sig) {
		return Hello{}, errors.New("the router's answer is not signed with its key")
	}
	h := Hello{SeenDSCP: raw.SeenDSCP, Key: raw.Key}
	if err := json.Unmarshal([]byte(raw.Info), &h.Info); err != nil {
		return Hello{}, err
	}
	return h, nil
}

// CopyPolicy is a router policy as a device may copy it: rules and
// options, tunnels by name, never devices or keys (snake
// internal/engine.CopyPolicy).
type CopyPolicy struct {
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	Tunnels    []string `json:"tunnels"`
	KillSwitch bool     `json:"kill_switch"`
	Domains    []string `json:"domains"`
	ASNs       []int    `json:"asns"`
	CIDRs      []string `json:"cidrs"`
	Leak       struct {
		DNSServer string `json:"dns_server,omitempty"`
		BlockDoT  bool   `json:"block_dot"`
		BlockDoH  bool   `json:"block_doh"`
		BlockQUIC bool   `json:"block_quic"`
		IPv6      string `json:"ipv6"`
	} `json:"leak"`
}

const policiesPrefix = "snake-client-policies-v1\n"

// Policies asks the router for its policies to copy and returns them
// with the key that signed them; the caller checks the key.
func (c *Client) Policies(ctx context.Context) ([]CopyPolicy, string, error) {
	nonce := c.nonce()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+c.addr.String()+"/api/client/policies?nonce="+nonce, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := c.once.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode == 404 {
		return nil, "", errors.New("this router's snake is too old to share its policies")
	}
	if resp.StatusCode != 200 {
		// Newer routers give policies only while their owner has opened
		// copying, and say so: pass their words on to the person.
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil && e.Error != "" {
			return nil, "", fmt.Errorf("the router refused (%d): %s", resp.StatusCode, e.Error)
		}
		return nil, "", fmt.Errorf("the router answered %d", resp.StatusCode)
	}
	var raw struct{ Policies, Key, Sig string }
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, "", err
	}
	key, err := base64.StdEncoding.DecodeString(raw.Key)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, "", errors.New("the router's key is not usable")
	}
	sig, err := base64.StdEncoding.DecodeString(raw.Sig)
	if err != nil || !ed25519.Verify(key, []byte(policiesPrefix+nonce+"\n"+raw.Policies), sig) {
		return nil, "", errors.New("the router's answer is not signed with its key")
	}
	var out []CopyPolicy
	if err := json.Unmarshal([]byte(raw.Policies), &out); err != nil {
		return nil, "", err
	}
	return out, raw.Key, nil
}

// Register tells the router that the connection this device is about to
// open from the given source port to dst belongs to a policy. The
// request must not carry a mark of its own: it uses a fresh context.
func (c *Client) Register(policy int, proto string, port int, dst netip.Addr) error {
	body, _ := json.Marshal(map[string]any{"flows": []map[string]any{{"policy": policy, "proto": proto, "port": port, "dst": dst.Unmap().String()}}})
	req, err := http.NewRequest("POST", "http://"+c.addr.String()+"/api/client/flows", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Snake-Client", "1")
	resp, err := c.keep.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e)
		return fmt.Errorf("the router refused the connection (%d): %s", resp.StatusCode, e.Error)
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

// Fingerprint is a short form of a key for people to compare.
func Fingerprint(key string) string {
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) < 8 {
		return ""
	}
	h := hex.EncodeToString(b[:8])
	return h[0:4] + " " + h[4:8] + " " + h[8:12] + " " + h[12:16]
}
