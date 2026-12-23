// Package router talks to the home router's snake daemon in connected
// mode. The router offers two requests that need no token (see the
// snake repository, internal/api/client.go):
//
//	GET  /api/client/hello?nonce=<hex>   who the router is, which policies it offers
//	POST /api/client/flows               "this connection of mine belongs to policy N"
//	GET  /api/client/policies?nonce=<hex> the policies' rules, to copy (newest routers: which icons to enter)
//	POST /api/client/policies             the same, with the icons the router's page shows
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

	"github.com/irisariuan/snakey-protocol/snakey/pass"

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
	// Active is the tunnel the policy uses right now (routers that
	// report it).
	Active string `json:"active,omitempty"`
	// Direct: the active tunnel is a connected snakey tunnel, so an app
	// may ask for a pass (Client.Pass) and connect to its server itself.
	Direct bool `json:"direct,omitempty"`
	// Choices are the tunnels a device may pick for its own connections
	// (routers that let it).
	Choices []Choice `json:"choices,omitempty"`
}

// Choice is a tunnel of a policy that a device may pick. It has an id of
// its own, which connections are registered and passes asked for with.
type Choice struct {
	ID     int    `json:"id"`
	Tunnel string `json:"tunnel"`
	Name   string `json:"name"`
	// Active and Direct are as in Policy. Active is another tunnel while
	// this one cannot be used: the pick then follows the policy.
	Active string `json:"active,omitempty"`
	Direct bool   `json:"direct,omitempty"`
}

// Pick is the policy for connections that picked one of its tunnels:
// they can only be registered, not tagged (Tag 0). name is the tunnel's,
// "" while it cannot be used. ok is false when the router does not let
// devices pick it.
func (p Policy) Pick(tunnel string) (pick Policy, name string, ok bool) {
	for _, c := range p.Choices {
		if c.Tunnel != tunnel {
			continue
		}
		pick, name = p, c.Name
		pick.ID, pick.Tag, pick.Active, pick.Direct = c.ID, 0, c.Active, c.Direct
		if name == "" {
			name = c.Tunnel
		}
		if c.Active != c.Tunnel {
			name = ""
		}
		return pick, name, true
	}
	return p, "", false
}

// PassRequest asks the router for a pass to a policy's snakey server.
// Only public keys are sent: the token is useless without the matching
// private keys.
type PassRequest struct {
	Policy   int    `json:"policy"`
	Name     string `json:"name"`
	Pin      string `json:"pin"`
	MambaKey string `json:"mamba_key,omitempty"`
	// Hops lets the pass be for a server up to that many further on than
	// the policy's own, when there are any (pass.Request.Hops). Older
	// routers do not look at it.
	Hops  int    `json:"hops,omitempty"`
	Nonce string `json:"nonce"` // set by Client.Pass
}

// Pass is the router's answer: a token for one session with the
// server, kept valid by heartbeats (Client.Heartbeat).
type Pass struct {
	Token            string `json:"token"`
	ID               string `json:"id"`
	Tunnel           string `json:"tunnel"`
	HeartbeatSeconds int    `json:"heartbeat_seconds"`
	TimeoutSeconds   int    `json:"timeout_seconds"`
	// End says why the pass is not for a server further on.
	End pass.Why `json:"end,omitempty"`
}

// Path is what lies behind the router for a policy (Client.Path).
type Path struct {
	// Tunnel is the active tunnel's id, Name its name for people and Kind
	// "snakey", "wireguard" or "openvpn". Empty without a usable tunnel.
	Tunnel string `json:"tunnel,omitempty"`
	Name   string `json:"name,omitempty"`
	Kind   string `json:"kind,omitempty"`
	// Why is why a device cannot go past the router; "" if it may try.
	Why PathWhy `json:"why,omitempty"`
	// Servers are the tunnel's server and those after it.
	Servers []pass.PathHop `json:"servers,omitempty"`
	// End is why Servers is empty although the tunnel is a snakey one.
	End pass.Why `json:"end,omitempty"`
}

// PathWhy is why a device cannot go past the router.
type PathWhy string

const (
	PathNoTunnel PathWhy = "none"    // no tunnel of the policy works
	PathDevices  PathWhy = "devices" // the policy is limited to some devices
	PathOther    PathWhy = "other"   // the tunnel is no snakey tunnel
	PathDown     PathWhy = "down"    // the tunnel is not connected
	PathClash    PathWhy = "clash"   // the server's address is also the router's own
)

// Info is what the router says about itself.
type Info struct {
	Version     string   `json:"version"`
	Policies    []Policy `json:"policies"`
	Flows       bool     `json:"flows"` // connections can be registered
	FlowSeconds int      `json:"flow_seconds"`
	Path        bool     `json:"path,omitempty"` // it answers Client.Path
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
		WebRTC    string `json:"webrtc,omitempty"` // "track" or "off"
		IPv6      string `json:"ipv6"`
	} `json:"leak"`
}

// maxIcons is more icons than any router asks a person for.
const maxIcons = 16

const policiesPrefix = "snake-client-policies-v1\n"

// NeedIcons is the error of Policies when the router's owner has opened
// copying and the icons its web page shows are to be entered on this
// device.
type NeedIcons struct {
	Count int // how many
	Text  string
}

func (e *NeedIcons) Error() string { return "the router refused (403): " + e.Text }

// Policies asks the router for its policies to copy and returns them
// with the key that signed them; the caller checks the key. icons are
// those the router's web page shows, as the person entered them; without
// any, a router answers with NeedIcons (older ones answer at once while
// copying is open). NeedIcons after icons were sent: the router refused
// these, and its words say whether to enter them again or to open copying
// again for new ones.
func (c *Client) Policies(ctx context.Context, icons []int) ([]CopyPolicy, string, error) {
	nonce := c.nonce()
	method, url, send := "GET", "http://"+c.addr.String()+"/api/client/policies", io.Reader(nil)
	if len(icons) > 0 {
		b, _ := json.Marshal(map[string]any{"nonce": nonce, "icons": icons})
		method, send = "POST", bytes.NewReader(b)
	} else {
		url += "?nonce=" + nonce
	}
	req, err := http.NewRequestWithContext(ctx, method, url, send)
	if err != nil {
		return nil, "", err
	}
	if send != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Snake-Client", "1")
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
			Icons int    `json:"icons"`
		}
		if json.Unmarshal(body, &e) == nil && e.Error != "" {
			if e.Icons == 0 && resp.StatusCode == 403 {
				e.Icons = len(icons)
			}
			if e.Icons > 0 && e.Icons <= maxIcons {
				return nil, "", &NeedIcons{Count: e.Icons, Text: e.Error}
			}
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

const passPrefix = "snake-client-pass-v1\n"

// Pass asks the router for a pass (see PassRequest). The router asks
// the far server, so this can take some seconds. The answer must be
// signed with key (the router's key, base64, as Hello gives it): the
// token names the server the device then sends traffic to.
func (c *Client) Pass(ctx context.Context, r PassRequest, key string) (Pass, error) {
	r.Nonce = c.nonce()
	var signed struct {
		Pass string `json:"pass"`
		Key  string `json:"key"`
		Sig  string `json:"sig"`
	}
	if err := c.call(ctx, 25*time.Second, "/api/client/pass", r, &signed); err != nil {
		return Pass{}, err
	}
	pub, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(pub) != ed25519.PublicKeySize || signed.Key != key {
		return Pass{}, errors.New("the pass is not from the expected router")
	}
	sig, err := base64.StdEncoding.DecodeString(signed.Sig)
	if err != nil || !ed25519.Verify(pub, []byte(passPrefix+r.Nonce+"\n"+signed.Pass), sig) {
		return Pass{}, errors.New("the pass is not signed with the router's key")
	}
	var p Pass
	if err := json.Unmarshal([]byte(signed.Pass), &p); err != nil {
		return Pass{}, err
	}
	if p.Token == "" || p.ID == "" {
		return Pass{}, errors.New("the router's answer has no pass")
	}
	return p, nil
}

const pathPrefix = "snake-client-path-v1\n"

// Path asks which servers a policy's traffic passes after the router. Only
// routers that say so in Info.Path answer it, with a signature by key (as
// for Pass).
func (c *Client) Path(ctx context.Context, policy int, key string) (Path, error) {
	nonce := c.nonce()
	var signed struct {
		Path string `json:"path"`
		Key  string `json:"key"`
		Sig  string `json:"sig"`
	}
	if err := c.call(ctx, 10*time.Second, "/api/client/path", map[string]any{"policy": policy, "nonce": nonce}, &signed); err != nil {
		return Path{}, err
	}
	pub, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(pub) != ed25519.PublicKeySize || signed.Key != key {
		return Path{}, errors.New("the answer is not from the expected router")
	}
	sig, err := base64.StdEncoding.DecodeString(signed.Sig)
	if err != nil || !ed25519.Verify(pub, []byte(pathPrefix+nonce+"\n"+signed.Path), sig) {
		return Path{}, errors.New("the answer is not signed with the router's key")
	}
	var p Path
	if err := json.Unmarshal([]byte(signed.Path), &p); err != nil {
		return Path{}, err
	}
	return p, nil
}

// Heartbeat keeps passes alive. The answer lists the ids the router
// still knows; a pass missing from it has ended.
func (c *Client) Heartbeat(ctx context.Context, ids []string) ([]string, error) {
	var a struct {
		Alive []string `json:"alive"`
	}
	err := c.call(ctx, 5*time.Second, "/api/client/heartbeat", map[string]any{"ids": ids}, &a)
	return a.Alive, err
}

// CancelPass ends a pass at once.
func (c *Client) CancelPass(ctx context.Context, id string) error {
	return c.call(ctx, 5*time.Second, "/api/client/pass/cancel", map[string]string{"id": id}, nil)
}

// call posts body as JSON and reads the JSON answer into out.
func (c *Client) call(ctx context.Context, timeout time.Duration, path string, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+c.addr.String()+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Snake-Client", "1")
	hc := &http.Client{Transport: c.once.Transport}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return fmt.Errorf("the router refused (%d): %s", resp.StatusCode, e.Error)
	}
	if out == nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(out)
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
