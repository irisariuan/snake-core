// Package decide answers the one question the data path asks for every
// new connection: where does it go?
//
// It mirrors the router's precedence (snake, internal/sniproxy
// applicable + matchIn): first the policies that apply to the app are
// kept, in order, as the router keeps the policies that apply to the
// device; then the first of them whose rules match the destination wins.
package decide

import (
	"net/netip"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake/pkg/match"
)

// Flow is a new connection.
type Flow struct {
	App config.App
	// Names are the names the destination address was looked up under:
	// the queried name first, then its CNAME chain. Empty when the
	// address was not learned from DNS.
	Names []string
	Dst   netip.Addr
	// Network ("tcp" or "udp") and Port of the connection; empty for a
	// name lookup. Leak protection looks at them.
	Network string
	Port    uint16
}

// Verdict is where a flow goes.
type Verdict struct {
	Action     string   `json:"action"` // config.ActionTunnel | ActionDirect | ActionBlock
	Policy     int      `json:"policy,omitempty"`
	PolicyName string   `json:"policy_name,omitempty"`
	Tunnels    []string `json:"tunnels,omitempty"` // priority order, for ActionTunnel
	KillSwitch bool     `json:"kill_switch,omitempty"`
	// Rule is the rule that matched: a domain rule, "cidr:..", "asn:..",
	// or "app" when the policy takes the whole app.
	Rule    string `json:"rule,omitempty"`
	Matched bool   `json:"matched"` // false: no policy matched, the flow goes out directly
	// DNSServer is the resolver to ask through the tunnel (the
	// policy's leak protection), when set.
	DNSServer string `json:"dns_server,omitempty"`
}

// ASNPrefixes returns the prefixes an autonomous system announces (nil
// when not known yet).
type ASNPrefixes func(asn int) []netip.Prefix

type policy struct {
	p            config.Policy
	apps, noApps []config.AppRule
	set          *match.Set
	nets         []netRule // include cidr/asn
	drops        []netRule // drop:cidr / drop:asn
	// routes: the policy has destinations of its own to route. Without
	// any, a policy with apps takes the whole app.
	routes bool
}

type netRule struct {
	pfx  netip.Prefix
	rule string
}

// Engine is a compiled configuration. It is immutable: build a new one
// when the configuration or the ASN data changes.
type Engine struct {
	pols []policy
	// Device-wide encrypted DNS modes (config.BlockPolicy/Always/Never).
	dot, doh string
	// NoNames are names answered "no such name" (DoH names when DoH is
	// refused for every app, canary names).
	doHNames, canary bool
	// Unsupported lists rules the client cannot honour yet, as
	// "policy: rule" lines, for the UI to show.
	Unsupported []string
}

// New compiles the enabled policies. The configuration must be valid.
func New(c *config.Config, asn ASNPrefixes) *Engine {
	e := &Engine{dot: c.BlockDoT, doh: c.BlockDoH, canary: c.CanaryOn()}
	e.doHNames = e.doh == config.BlockAlways
	pols := c.Policies
	if c.Mimic != nil {
		pols = []config.Policy{MimicPolicy(c)}
	}
	for _, p := range pols {
		if p.ID != config.MimicPolicyID {
			p = c.Effective(p)
		}
		if !p.Enabled {
			continue
		}
		pol := policy{p: p}
		for _, a := range p.Apps {
			if r, err := config.ParseApp(a); err == nil {
				pol.apps = append(pol.apps, r)
			}
		}
		for _, a := range p.ExcludeApps {
			if r, err := config.ParseApp(a); err == nil {
				pol.noApps = append(pol.noApps, r)
			}
		}
		domains, asns, cidrs := c.Rules(p)
		pol.set, _ = match.Compile(domains)
		for _, s := range cidrs {
			if pfx, err := config.ParsePrefix(s); err == nil {
				pol.nets = append(pol.nets, netRule{pfx, "cidr:" + pfx.String()})
			}
		}
		for _, n := range asns {
			pol.nets = append(pol.nets, asnRules(asn, n, "asn:")...)
		}
		for _, s := range pol.set.DropCIDRs {
			if pfx, err := config.ParsePrefix(s); err == nil {
				pol.drops = append(pol.drops, netRule{pfx, "drop:cidr:" + pfx.String()})
			}
		}
		for _, n := range pol.set.DropASNs {
			pol.drops = append(pol.drops, asnRules(asn, n, "drop:asn:")...)
		}
		pol.routes = len(pol.set.Include)+len(pol.set.Session)+len(cidrs)+len(asns) > 0
		// Conditional and route: rules need per-device session state the
		// client does not keep yet.
		for _, r := range pol.set.Routes {
			_ = r
			e.Unsupported = append(e.Unsupported, p.Name+": if:/route: rules are not applied on this device yet")
			break
		}
		e.pols = append(e.pols, pol)
	}
	return e
}

// MimicPolicy is the one policy mimic mode decides with: every
// destination but the local network, through the tunnel to the router
// (directly when there is none). At that router's home it has no router
// policy, so the router routes it by its own rules.
func MimicPolicy(c *config.Config) config.Policy {
	m := c.Mimic
	name := "Mimic"
	if r, ok := c.SavedRouter(m.Router); ok && r.Name != "" {
		name = "Mimic " + r.Name
	}
	p := config.Policy{ID: config.MimicPolicyID, Name: name, Enabled: true, AllTraffic: true, KillSwitch: config.Ptr(m.KillSwitch)}
	if m.Tunnel != "" {
		p.Tunnels = []string{m.Tunnel}
	} else {
		p.Action = config.ActionDirect
	}
	return p
}

func asnRules(asn ASNPrefixes, n int, prefix string) []netRule {
	if asn == nil {
		return nil
	}
	var out []netRule
	rule := prefix + itoa(n)
	for _, pfx := range asn(n) {
		out = append(out, netRule{pfx.Masked(), rule})
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for ; n > 0; n /= 10 {
		i--
		b[i] = byte('0' + n%10)
	}
	return string(b[i:])
}

func anyApp(rules []config.AppRule, a config.App) bool {
	for _, r := range rules {
		if r.Match(a) {
			return true
		}
	}
	return false
}

// applies: the policy handles this app at all.
func (p *policy) applies(a config.App) bool {
	if anyApp(p.noApps, a) {
		return false
	}
	return len(p.apps) == 0 || anyApp(p.apps, a)
}

func inNets(nets []netRule, a netip.Addr) (string, bool) {
	if !a.IsValid() {
		return "", false
	}
	a = a.Unmap()
	for _, n := range nets {
		if n.pfx.Contains(a) {
			return n.rule, true
		}
	}
	return "", false
}

// Decide returns where the flow goes. A flow no policy matches goes out
// directly (Matched false).
func (e *Engine) Decide(f Flow) Verdict {
	if rule := e.encryptedDNS(f); rule != "" {
		return Verdict{Action: config.ActionBlock, Rule: rule, Matched: true, PolicyName: "Encrypted DNS (all apps)"}
	}
	for i := range e.pols {
		p := &e.pols[i]
		if !p.applies(f.App) {
			continue
		}
		if rule := p.leak(f, e.dot != config.BlockNever, e.doh != config.BlockNever); rule != "" {
			return p.verdict(config.ActionBlock, rule)
		}
		var res match.Result
		if len(f.Names) > 0 {
			res = p.set.MatchAny(f.Names...)
		}
		// An exclusion vetoes this policy for the destination; a later
		// policy can still match it.
		if res.Excluded != "" {
			continue
		}
		// Drop rules come before include rules.
		if res.Matched && res.Drop {
			return p.verdict(config.ActionBlock, res.Rule)
		}
		if rule, ok := inNets(p.drops, f.Dst); ok {
			return p.verdict(config.ActionBlock, rule)
		}
		if res.Matched && !res.Route {
			// On one device a session: rule is a plain rule: the device
			// that looked the name up is this one.
			return p.verdict(p.action(), res.Rule)
		}
		if rule, ok := inNets(p.nets, f.Dst); ok {
			return p.verdict(p.action(), rule)
		}
		// Apps only: the whole app.
		if len(p.apps) > 0 && !p.routes && !p.p.AllTraffic {
			return p.verdict(p.action(), "app")
		}
		// Everything else, but the local network. A name lookup (no
		// address) is taken too, so names resolve where the traffic goes.
		if p.p.AllTraffic && !(f.Dst.IsValid() && config.LocalNetwork(f.Dst)) {
			return p.verdict(p.action(), "all")
		}
	}
	return Verdict{Action: config.ActionDirect}
}

// leak names the leak protection rule of the policy that refuses the
// flow, or "". It covers every connection of the policy's apps (of every
// app when the policy names none), like the router's covers its devices.
func (p *policy) leak(f Flow, dot, doh bool) string {
	l := p.p.Leak
	if p.action() != config.ActionTunnel || f.Network == "" {
		return ""
	}
	switch {
	case dot && config.On(l.BlockDoT) && f.Port == 853:
		return "leak:dot"
	case config.On(l.BlockQUIC) && f.Network == "udp" && f.Port == 443:
		return "leak:quic"
	case doh && config.On(l.BlockDoH) && f.Port == 443 && config.IsDoH(f.Dst, f.Names):
		return "leak:doh"
	case l.IPv6 == config.LeakIPv6Block && f.Dst.IsValid() && !f.Dst.Unmap().Is4():
		return "leak:ipv6"
	}
	return ""
}

// encryptedDNS refuses DNS over TLS / HTTPS for every app when the
// device-wide switch says always.
func (e *Engine) encryptedDNS(f Flow) string {
	if f.Network == "" {
		return ""
	}
	switch {
	case e.dot == config.BlockAlways && f.Port == 853:
		return "dns:dot"
	case e.doh == config.BlockAlways && f.Port == 443 && config.IsDoH(f.Dst, f.Names):
		return "dns:doh"
	}
	return ""
}

// NoSuchName reports whether a lookup of name is answered "no such
// name" by the device itself, and why: a DoH resolver's name while DoH
// is refused for every app, or a canary name.
func (e *Engine) NoSuchName(name string) (string, bool) {
	switch {
	case e.canary && config.IsCanary(name):
		return "dns:canary", true
	case e.doHNames && config.IsDoHName(name):
		return "dns:doh", true
	}
	return "", false
}

func (p *policy) action() string {
	if p.p.Action == "" {
		return config.ActionTunnel
	}
	return p.p.Action
}

func (p *policy) verdict(action, rule string) Verdict {
	v := Verdict{Action: action, Policy: p.p.ID, PolicyName: p.p.Name, Rule: rule, Matched: true}
	if action == config.ActionTunnel {
		v.Tunnels = p.p.Tunnels
		v.KillSwitch = config.On(p.p.KillSwitch)
		v.DNSServer = p.p.Leak.Server()
	}
	return v
}
