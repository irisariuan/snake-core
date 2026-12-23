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
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/match"
)

// Flow is a new connection.
type Flow struct {
	App config.App
	// Names are the names the destination address was looked up under:
	// the queried name first, then its CNAME chain. Empty when the
	// address was not learned from DNS.
	Names []string
	// Reverse are the reverse DNS names of Dst (package rdns), when there
	// are no Names. Only actions with matchreversedns=1 go by them.
	Reverse []string
	Dst     netip.Addr
	// Network ("tcp" or "udp") and Port of the connection; empty for a
	// name lookup. Leak protection looks at them.
	Network string
	Port    uint16
	// Near: Dst is on a network the device is on now (asked for private
	// addresses only). A policy that takes all traffic leaves it alone.
	Near bool
	// At is the key of the saved router whose network the device is on,
	// "" away: each policy's action for that place applies.
	At string
	// Lead is the address a redirect: rule leads the flow to, once it is
	// known: what refuses addresses (leak protection, drop: rules) goes by
	// it then, not by Dst.
	Lead netip.Addr
	// Sessions is what if:, route: and drop[...]: rules remember; nil:
	// nothing is open and nothing was decided before.
	Sessions *Sessions
	// Opening: the connection is about to be opened, so what the rules
	// decide is remembered. Not set by who only asks.
	Opening bool
	// As, when not 0, is the policy that takes the flow though none of its
	// rules does (config.Leak.WebRTC), if it runs.
	As int
	// Lookup: the name is being looked up (there is no Dst yet).
	Lookup bool
	// KillOnly: only policies that never let their traffic out directly
	// (policy.keeps) count, the others are paused.
	KillOnly bool
	// pastDrops leaves the drop: rules for names out: where would the flow
	// go without them?
	pastDrops bool
	// NoSteps leaves the if:, route: and drop[...]: rules out, and with
	// them the sessions: only the plain rules count.
	NoSteps bool
	// reverse: Names are those of Reverse.
	reverse bool
	// leftOut: an exclusion has one of the reverse names, so what a rule
	// decided by them before no longer counts.
	leftOut bool
}

// to is the address the flow is really going to.
func (f Flow) to() netip.Addr {
	if f.Lead.IsValid() {
		return f.Lead
	}
	return f.Dst
}

// Verdict is where a flow goes.
type Verdict struct {
	Action     string   `json:"action"` // config.ActionTunnel | ActionDirect | ActionBlock
	Policy     int      `json:"policy,omitempty"`
	PolicyName string   `json:"policy_name,omitempty"`
	Tunnels    []string `json:"tunnels,omitempty"` // priority order, for ActionTunnel
	KillSwitch bool     `json:"kill_switch,omitempty"`
	// Rule is the rule that matched: a domain rule, "cidr:..", "asn:..",
	// or "app" when the policy takes the whole app and RuleAll when it
	// takes all traffic.
	Rule    string `json:"rule,omitempty"`
	Matched bool   `json:"matched"` // false: no policy matched, the flow goes out directly
	// Blocked: a lookup, and the connections to its name are refused. The
	// rest says where the lookup goes.
	Blocked bool `json:"-"`
	// Pretend: a blocked TCP connection is opened and never answered
	// (config.Policy.DropMode) instead of refused.
	Pretend bool `json:"pretend,omitempty"`
	// WebRTC: the calls of the same app go this way too.
	WebRTC bool `json:"-"`
	// Redirect is the name or address to connect to instead (redirect:
	// rules); the lookup of its name goes the way of the policy's others.
	Redirect string `json:"redirect,omitempty"`
	// SendTo is where the browser is sent instead (redirect[mode=browser]:
	// rules): this device answers, and nothing goes out.
	SendTo string `json:"send_to,omitempty"`
	// DNSServer is the resolver to ask through the tunnel (the
	// policy's leak protection), when set.
	DNSServer string `json:"dns_server,omitempty"`
	// Encrypted is the same server when it is asked encrypted.
	Encrypted config.Resolver `json:"-"`
	// RouterPolicy is the router's policy that carries the connection
	// (Action config.ActionRouter).
	RouterPolicy string `json:"router_policy,omitempty"`
	// RouterTunnel is the tunnel of RouterPolicy the device's policy
	// picked, by id. RouterTunnelName is its name when the router used
	// that tunnel for this connection (filled in by the engine).
	RouterTunnel     string `json:"router_tunnel,omitempty"`
	RouterTunnelName string `json:"router_tunnel_name,omitempty"`
	// Via names the saved router the connection is handed to.
	Via string `json:"via,omitempty"`
	// ViaTunnel is this device's tunnel to that router.
	ViaTunnel string `json:"-"`
	// Country is where the connection must come out ("" anywhere, see
	// config.Policy.Country).
	Country string `json:"expected_country,omitempty"`
	// Place is "away" or the name of the saved router the device is at.
	Place string `json:"place,omitempty"`
	// RouterDecides: Action is ActionDirect because the policy leaves
	// the connection to the router the device is at, not because it says
	// to go out directly.
	RouterDecides bool `json:"router_decides,omitempty"`
}

// ASNPrefixes returns the ranges an autonomous system announces (nil
// when not known yet).
type ASNPrefixes func(asn int) *Prefixes

type policy struct {
	p config.Policy
	// own is the policy's own switch, which counts while no profile
	// runs (a profile has its own set: config.Config.On).
	own bool
	// apps are the apps the policy takes (not those only named for site
	// rules, route=false).
	apps, noApps []config.AppRule
	// dest are the policy's plain destinations, for apps (or every app).
	dest
	// base: the plain part of the policy covers something. It does not
	// when all the policy has are site rules for single apps: then other
	// apps are none of its business.
	base bool
	// scopes are the site rules for single apps, by app.
	scopes []scope
}

// scope is the site rules one app (or tag) has of its own.
type scope struct {
	apps []config.AppRule
	dest
}

// dest is a set of destination rules.
type dest struct {
	prefix string     // of the rules' names in verdicts
	set    *match.Set // without the plain drop: rules
	drop   *match.Set // those; nil: there are none
	nets   []netRule  // include cidr/asn
	drops  []netRule  // drop:cidr / drop:asn
	excl   []netRule  // !address
	// routes: there are destinations to route. Without any, a policy
	// with apps takes the whole app.
	routes bool
	// steps are the if:, route: and drop[...]: rules (sessions.go), taken
	// out of set.
	steps steps
	// shares: rules written for a router name a device or group (share=).
	shares bool
	// asns are the network numbers in the rules, noList those whose
	// ranges are not known yet: their rules do nothing.
	asns, noList []int
}

// newDest compiles destination rules.
func newDest(prefix string, domains []string, asns []int, cidrs []string, asn ASNPrefixes) dest {
	d := dest{prefix: prefix}
	domains, excl, _ := config.SplitExcluded(domains)
	for _, pfx := range excl {
		d.excl = append(d.excl, netRule{pfx: pfx, rule: "!" + pfx.String()})
	}
	d.set, _ = match.Compile(domains)
	// Left in the set, the names of these rules would match there without
	// going anywhere and hide the plain rules for them.
	d.steps = newSteps(d.set.Steps)
	d.set.Steps = nil
	// Apart, so that a lookup can go past them (Flow.pastDrops).
	if len(d.set.Drop) > 0 {
		d.drop = &match.Set{Drop: d.set.Drop}
		d.set.Drop = nil
	}
	d.shares = d.steps.shares()
	for _, s := range cidrs {
		if pfx, err := config.ParsePrefix(s); err == nil {
			d.nets = append(d.nets, netRule{pfx: pfx, rule: "cidr:" + pfx.String()})
		}
	}
	for _, n := range asns {
		d.nets = d.asnRule(d.nets, asn, n, "asn:")
	}
	for i, s := range d.set.DropCIDRs {
		if pfx, err := config.ParsePrefix(s); err == nil {
			d.drops = append(d.drops, netRule{pfx: pfx, rule: "drop:cidr:" + pfx.String(), drop: d.set.DropCIDRTypes[i]})
		}
	}
	for i, n := range d.set.DropASNs {
		had := len(d.drops)
		d.drops = d.asnRule(d.drops, asn, n, "drop:asn:")
		for j := range d.drops[had:] {
			d.drops[had+j].drop = d.set.DropASNTypes[i]
		}
	}
	d.routes = len(d.set.Include)+len(d.set.Session)+len(d.set.Redirects)+len(cidrs)+len(asns) > 0 || d.steps.route()
	return d
}

// acts: there are destinations to route or to refuse. Comments do
// nothing, and exclusions only take away from the policy.
func (d *dest) acts() bool {
	s := d.set
	return d.routes || d.drop != nil || len(d.steps.list)+len(s.DropASNs)+len(s.DropCIDRs) > 0
}

// newScopes groups the site rules for single apps by app. tagged are the
// policy's apps by tag; unknown lists tags it does not have.
func newScopes(rules []config.AppSite, tagged map[string][]config.AppRule, asn ASNPrefixes) (out []scope, unknown []string) {
	type lines struct {
		apps    []config.AppRule
		domains []string
		asns    []int
		cidrs   []string
	}
	by := map[string]*lines{}
	var order []string
	for _, r := range rules {
		k := r.Prefix()
		l := by[k]
		if l == nil {
			l = &lines{}
			if r.Tag == "" {
				l.apps = []config.AppRule{r.App}
			} else if l.apps = tagged[r.Tag]; len(l.apps) == 0 {
				unknown = append(unknown, r.Tag)
			}
			by[k] = l
			order = append(order, k)
		}
		switch {
		case r.ASN != 0:
			l.asns = append(l.asns, r.ASN)
		case r.CIDR != "":
			l.cidrs = append(l.cidrs, r.CIDR)
		default:
			l.domains = append(l.domains, r.Domain)
		}
	}
	for _, k := range order {
		if l := by[k]; len(l.apps) > 0 {
			out = append(out, scope{l.apps, newDest(k, l.domains, l.asns, l.cidrs, asn)})
		}
	}
	return out, unknown
}

// netRule is a rule for the addresses in pfx or, when set, in list.
type netRule struct {
	pfx  netip.Prefix
	list *Prefixes
	rule string
	drop string // a drop rule's type= ("": the policy's DropMode)
}

// Engine is a compiled configuration. It is immutable: build a new one
// when the configuration or the ASN data changes.
type Engine struct {
	pols []policy
	cfg  *config.Config
	// The saved routers' tunnels (for via) and names, by key.
	routerTunnel, routerName map[string]string
	// Device-wide encrypted DNS modes (config.BlockPolicy/Always/Never).
	dot, doh string
	// NoNames are names answered "no such name" (DoH names when DoH is
	// refused for every app, canary names).
	doHNames, canary bool
	// dnsDrops: a rule has blockdns=1 (see RefusesLookup).
	dnsDrops bool
	// reverse: a rule has matchreversedns=1 (see ReverseWays).
	reverse bool
	// between runs between the two looks of Decide, for tests.
	between func()
	// Unsupported lists rules the client cannot honour yet, as
	// "policy: rule" lines, for the UI to show.
	Unsupported []string
	// ASNs are the network numbers the policies' rules name, sorted:
	// those the ASNPrefixes given to New should know.
	ASNs []int
}

// New compiles the enabled policies. The configuration must be valid.
func New(c *config.Config, asn ASNPrefixes) *Engine {
	e := &Engine{dot: c.BlockDoT, doh: c.BlockDoH, canary: c.CanaryOn(), routerTunnel: map[string]string{}, routerName: map[string]string{}}
	e.doHNames = e.doh == config.BlockAlways
	e.cfg = c
	for _, r := range c.Routers {
		e.routerTunnel[r.Key] = r.Tunnel
		e.routerName[r.Key] = r.Name
	}
	for _, p := range c.Policies {
		if !c.MayRun(p) {
			continue
		}
		own := p.Enabled
		p = c.Effective(p)
		pol := policy{p: p, own: own}
		limited := false
		tagged := map[string][]config.AppRule{}
		for _, a := range p.Apps {
			r, err := config.ParseApp(a)
			if err != nil {
				continue
			}
			if r.Tag != "" {
				tagged[r.Tag] = append(tagged[r.Tag], r)
			}
			if r.Limited {
				limited = true
			} else {
				pol.apps = append(pol.apps, r)
			}
		}
		for _, a := range p.ExcludeApps {
			if r, err := config.ParseApp(a); err == nil {
				pol.noApps = append(pol.noApps, r)
			}
		}
		domains, asns, cidrs := c.Rules(p)
		domains, scoped, _ := config.SplitAppSites(domains)
		pol.dest = newDest("", domains, asns, cidrs, asn)
		var unknown []string
		pol.scopes, unknown = newScopes(scoped, tagged, asn)
		for _, t := range unknown {
			e.Unsupported = append(e.Unsupported, p.Name+": "+config.UnknownTag(t).Error())
		}
		pol.base = len(pol.apps) > 0 || p.AllTraffic || pol.acts() || !limited && len(scoped) == 0
		noList := pol.noList
		e.dnsDrops = e.dnsDrops || pol.drop.BlocksDNS() || pol.steps.blockDNS()
		e.reverse = e.reverse || pol.steps.reverse
		e.ASNs = append(e.ASNs, pol.asns...)
		for _, s := range pol.scopes {
			noList = append(noList, s.noList...)
			e.dnsDrops = e.dnsDrops || s.drop.BlocksDNS()
			e.ASNs = append(e.ASNs, s.asns...)
		}
		if len(noList) > 0 {
			slices.Sort(noList)
			var names []string
			for _, n := range slices.Compact(noList) {
				names = append(names, "asn:"+strconv.Itoa(n))
			}
			e.Unsupported = append(e.Unsupported, p.Name+": "+strings.Join(names, ", ")+": not applied until the address list is downloaded")
		}
		if pol.steps.reverse && c.PlaceOf(p, "").Action != config.ActionTunnel {
			e.Unsupported = append(e.Unsupported, p.Name+": matchreversedns= is not applied: the policy has no tunnel of its own to ask for the name through")
		}
		if pol.shares {
			e.Unsupported = append(e.Unsupported, p.Name+": share= with a device or a group is not applied on this device")
		}
		e.pols = append(e.pols, pol)
	}
	slices.Sort(e.ASNs)
	e.ASNs = slices.Compact(e.ASNs)
	return e
}

// asnRule adds the rule for network number n to rules, if its ranges are
// known.
func (d *dest) asnRule(rules []netRule, asn ASNPrefixes, n int, prefix string) []netRule {
	d.asns = append(d.asns, n)
	if asn != nil {
		if list := asn(n); list != nil {
			return append(rules, netRule{list: list, rule: prefix + strconv.Itoa(n)})
		}
	}
	d.noList = append(d.noList, n)
	return rules
}

// runs: the policy is on, by the profile that runs or its own switch.
func (p *policy) runs(prof *config.Profile) bool {
	if prof != nil {
		return prof.Has(p.p.ID)
	}
	return p.own
}

// keeps: the policy's traffic never goes out directly at the place, by its
// kill switch or because it blocks when the way to its router is down.
func (p *policy) keeps(pl config.Place) bool {
	return config.On(p.p.KillSwitch) || pl.Action == config.ActionVia && p.p.ViaFallback == config.FallbackBlock
}

func anyApp(rules []config.AppRule, a config.App) bool {
	for _, r := range rules {
		if r.Match(a) {
			return true
		}
	}
	return false
}

// dests adds to out the destination rules the policy has for this app:
// the plain ones, when it takes the app, and the app's own. None: the
// policy does not handle this app at all. plain says whether the first
// are the plain ones.
func (p *policy) dests(a config.App, out []*dest) (_ []*dest, plain bool) {
	if anyApp(p.noApps, a) {
		return out, false
	}
	if p.base && (len(p.apps) == 0 || anyApp(p.apps, a)) {
		out, plain = append(out, &p.dest), true
	}
	for i := range p.scopes {
		if s := &p.scopes[i]; anyApp(s.apps, a) {
			out = append(out, &s.dest)
		}
	}
	// Exclusions for every app hold for an app's own sites too.
	if !p.base && len(p.apps) == 0 && len(out) > 0 && len(p.set.Exclude)+len(p.excl) > 0 {
		out = append(out, &p.dest)
	}
	return out, plain
}

// found is what matchDests says about a flow.
type found int

const (
	foundNone  found = iota
	foundLeave       // an exclusion: the policy leaves the flow alone
	foundDrop
	foundRoute
)

// matchDests finds the rule for the flow in the destination rules of an app,
// in the router's order: an exclusion in any of them leaves the flow to
// later policies, then drop rules come before include rules. if:, route:
// and drop[...]: rules do one or the other (steps); when they say nothing
// the other rules for the name do. A redirect: rule comes before all that
// route. arg is the type= of the drop rule that matched, or where the
// redirect: rule leads.
func matchDests(policy int, ds []*dest, f Flow) (rule string, what found, arg string) {
	var buf [4]match.Result
	res := buf[:0]
	for _, d := range ds {
		var r match.Result
		if len(f.Names) > 0 {
			r = d.match(f)
		}
		if r.Excluded != "" {
			return "", foundLeave, ""
		}
		if _, ok := inNets(d.excl, f.Dst); ok {
			return "", foundLeave, ""
		}
		res = append(res, r)
	}
	if len(f.Names) == 0 && len(f.Reverse) > 0 && excludes(ds, f.Reverse) {
		f.Reverse, f.leftOut = nil, true
	}
	// What the steps of each say.
	type said struct {
		rule string
		what found
		drop string
	}
	var sbuf [4]said
	say := sbuf[:0]
	for i, d := range ds {
		var x said
		if !f.NoSteps && d.dropped(f.to()) == nil && !(res[i].Matched && res[i].Drop) {
			list, drops := d.steps.matching(f.Names)
			if drops || !beforeSteps(res[i]) {
				x.rule, x.what, x.drop = d.steps.decide(f.Sessions, policy, f, list)
			}
			if x.what == foundNone && len(f.Names) == 0 && len(f.Reverse) > 0 && d.steps.reverse {
				g := f
				g.Names, g.reverse = f.Reverse, true
				if list := match.ReverseSteps(d.steps.list, g.Names...); len(list) > 0 {
					x.rule, x.what, x.drop = d.steps.decide(f.Sessions, policy, g, list)
				}
			}
		}
		say = append(say, x)
	}
	for i, d := range ds {
		if res[i].Matched && res[i].Drop {
			return d.prefix + res[i].Rule, foundDrop, res[i].DropType
		}
		if n := d.dropped(f.to()); n != nil {
			return d.prefix + n.rule, foundDrop, n.drop
		}
		if say[i].what == foundDrop {
			return d.prefix + say[i].rule, foundDrop, say[i].drop
		}
	}
	name := ""
	if len(f.Names) > 0 {
		name = f.Names[0]
	}
	// The app's own before those of all the policy's apps.
	for _, own := range []bool{true, false} {
		for _, d := range ds {
			if (d.prefix != "") != own {
				continue
			}
			if p, ok := d.set.Redirect(name, f.Dst); ok {
				if p.Browser {
					return d.prefix + p.Raw, foundRoute, sendArg + p.To
				}
				return d.prefix + p.Raw, foundRoute, p.To
			}
		}
	}
	for i, d := range ds {
		if say[i].what == foundRoute {
			return d.prefix + say[i].rule, foundRoute, ""
		}
		// On one device a session: rule is a plain rule: the device
		// that looked the name up is this one.
		if res[i].Matched {
			return d.prefix + res[i].Rule, foundRoute, ""
		}
		if rule, ok := inNets(d.nets, f.Dst); ok {
			return d.prefix + rule, foundRoute, ""
		}
	}
	return "", foundNone, ""
}

// sendArg stands before where a redirect: rule sends the browser, in arg.
const sendArg = "browser:"

// excludes: an exclusion has one of the names.
func excludes(ds []*dest, names []string) bool {
	return slices.ContainsFunc(ds, func(d *dest) bool { return d.set.Excludes(names...) })
}

// match finds the rule for the flow's names: exclusions first, then plain
// drop: rules, then the others.
func (d *dest) match(f Flow) match.Result {
	r := d.set.MatchAny(f.Names...)
	if r.Excluded == "" && d.drop != nil && !f.pastDrops {
		if x := d.drop.MatchAny(f.Names...); x.Matched {
			return x
		}
	}
	return r
}

// dropped is the drop: rule for an address, or nil.
func (d *dest) dropped(a netip.Addr) *netRule {
	if i := netIndex(d.drops, a); i >= 0 {
		return &d.drops[i]
	}
	return nil
}

func inNets(nets []netRule, a netip.Addr) (string, bool) {
	if i := netIndex(nets, a); i >= 0 {
		return nets[i].rule, true
	}
	return "", false
}

func netIndex(nets []netRule, a netip.Addr) int {
	if !a.IsValid() {
		return -1
	}
	a = a.Unmap()
	for i := range nets {
		n := &nets[i]
		if n.list != nil && n.list.Contains(a) || n.list == nil && n.pfx.Contains(a) {
			return i
		}
	}
	return -1
}

// Decide returns where the flow goes. A flow no policy matches goes out
// directly (Matched false).
func (e *Engine) Decide(f Flow) Verdict {
	rule := e.encryptedDNS(f)
	if f.KillOnly {
		rule = "" // for every app, not a policy's: paused
	}
	wide := rule
	if rule == "" {
		return e.decide(f, &wide)
	}
	refused := Verdict{Action: config.ActionBlock, Rule: rule, Matched: true, PolicyName: allApps}
	// Nothing is remembered of a connection the device refuses, so ask
	// first.
	ask := f
	ask.Opening = false
	v := e.decide(ask, &wide)
	if wide == "" && f.Opening {
		// Other connections may have closed since: it has to be allowed
		// this time too.
		if e.between != nil {
			e.between()
		}
		wide = rule
		v = e.decide(f, &wide)
	}
	// The device's word, unless the policy refuses the same by its own.
	if wide != "" && v.Rule != "leak:dot" && v.Rule != "leak:doh" {
		return refused
	}
	return v
}

// allApps is what the records name as the policy of what the device-wide
// encrypted DNS settings refuse.
const allApps = "Encrypted DNS (all apps)"

// choice is what was chosen for the policy itself about what the
// device-wide setting named by rule refuses: true refuses it, nil leaves
// it to the setting.
func (p *policy) choice(rule string) *bool {
	l := &p.p.Leak
	switch {
	case rule == "dns:dot" && l.OwnDoT:
		return l.BlockDoT
	case rule == "dns:doh" && l.OwnDoH:
		return l.BlockDoH
	case rule == "dns:canary":
		return l.DoHCanary
	}
	return nil
}

// decide is Decide by the policies alone. wide is the device-wide rule
// that refuses the flow; it is cleared when a policy allows the flow. A
// policy that names apps speaks for all their connections, one that names
// none only for those it takes: it would open every app's otherwise.
func (e *Engine) decide(f Flow, wide *string) Verdict {
	prof, _ := e.cfg.ProfileAt(f.At)
	// blocked is what refuses the connections to a name being looked up.
	// Its lookup goes on to the rules after that one: a tunnel that takes
	// the other traffic takes it too, or the blocked name alone would be
	// asked past it. Only a tunnel: else it stays the blocking policy's.
	var blocked *Verdict
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) {
			continue
		}
		if f.As != 0 && (f.As != p.p.ID || !config.On(p.p.Leak.WebRTC)) {
			continue
		}
		var buf [4]*dest
		dests, plain := p.dests(f.App, buf[:0])
		if len(dests) == 0 && f.As == 0 {
			continue
		}
		pl := e.cfg.PlaceOf(p.p, f.At)
		if f.KillOnly && !p.keeps(pl) {
			continue
		}
		tunnelled := pl.Action == config.ActionTunnel || pl.Action == config.ActionVia
		f := f
		if pl.Action != config.ActionTunnel {
			f.Reverse = nil // see ReverseWays
		}
		own := p.choice(*wide)
		if own != nil && plain && len(p.apps) > 0 {
			if *own {
				// No later policy allows it, also when this one does
				// not use a tunnel and so has no leak protection.
				return e.refuse(p, f, "leak:"+strings.TrimPrefix(*wide, "dns:"))
			}
			*wide = ""
		}
		if rule := p.leak(f, tunnelled); rule != "" {
			return e.refuse(p, f, rule)
		}
		rule, what, arg := p.takes(dests, plain, f)
		if (what == foundDrop || what == foundRoute) && own != nil && !*own {
			*wide = ""
		}
		if f.Lookup && (what == foundDrop || what == foundRoute && pl.Action == config.ActionBlock) {
			if blocked == nil {
				v := e.verdict(p, f, config.Place{Action: config.ActionBlock}, rule)
				if what == foundDrop {
					v.Pretend = match.Pretends(arg, v.Pretend)
				}
				blocked = &v
			}
			if pl.Action == config.ActionBlock {
				continue
			}
			past := f
			past.pastDrops = true
			rule, what, arg = p.takes(dests, plain, past)
		}
		switch what {
		case foundDrop:
			v := e.verdict(p, f, config.Place{Action: config.ActionBlock}, rule)
			v.Pretend = match.Pretends(arg, v.Pretend)
			return v
		case foundRoute:
			if rule == RuleAll && pl.Action == config.PlaceRouterPolicy && config.Private(f.Dst) {
				// The router's policies leave private addresses alone
				// too: it knows its networks and sends these there.
				pl = config.Place{Action: config.PlaceRouterDecides}
			}
			v := e.verdict(p, f, pl, rule)
			if blocked != nil && v.Action != config.ActionTunnel {
				return *blocked
			}
			v.Blocked = blocked != nil
			if v.Action != config.ActionBlock && !v.Blocked {
				if to, ok := strings.CutPrefix(arg, sendArg); ok {
					v.SendTo = to
				} else {
					v.Redirect = arg
				}
			}
			return v
		}
		if f.As != 0 && what != foundLeave {
			return e.verdict(p, f, pl, "leak:webrtc")
		}
		// A later policy can still match it.
	}
	if blocked != nil {
		return *blocked
	}
	return Verdict{Action: config.ActionDirect}
}

// RuleAll is the rule of a verdict of a policy that takes all traffic.
const RuleAll = "all"

// RuleIPv6 is the rule of a verdict that refuses IPv6 only: the site may be
// reached over IPv4.
const RuleIPv6 = "leak:ipv6"

// refuse is the verdict of leak protection. It never pretends: the program
// is to try another way at once.
func (e *Engine) refuse(p *policy, f Flow, rule string) Verdict {
	v := e.verdict(p, f, config.Place{Action: config.ActionBlock}, rule)
	v.Pretend = false
	return v
}

// takes says whether the policy takes the flow, and by which rule; arg as
// in matchDests. dests and plain are what p.dests gave for its app.
func (p *policy) takes(dests []*dest, plain bool, f Flow) (rule string, what found, arg string) {
	if rule, what, arg = matchDests(p.p.ID, dests, f); what != foundNone || !plain {
		return rule, what, arg
	}
	// Apps only: the whole app.
	if len(p.apps) > 0 && !p.routes && !p.p.AllTraffic {
		return "app", foundRoute, ""
	}
	// Everything, but the networks the device is on. A name lookup (no
	// address) is taken too, so names resolve where the traffic goes.
	if p.p.AllTraffic && !(f.Dst.IsValid() && (config.LinkOnly(f.Dst) || f.Near && config.Private(f.Dst))) {
		return RuleAll, foundRoute, ""
	}
	return "", foundNone, ""
}

// leak names the leak protection rule of the policy that refuses the
// flow, or "". It covers every connection of the policy's apps (of every
// app when the policy names none), like the router's covers its devices.
// An app that only has site rules of its own is one of them: a lookup
// or connection the policy cannot read would get past those rules.
func (p *policy) leak(f Flow, tunnelled bool) string {
	l := p.p.Leak
	if !tunnelled || f.Network == "" {
		return ""
	}
	switch {
	case config.On(l.BlockDoT) && f.Port == 853:
		return "leak:dot"
	case config.On(l.BlockQUIC) && f.Network == "udp" && f.Port == 443:
		return "leak:quic"
	case config.On(l.BlockDoH) && f.Port == 443 && config.IsDoH(f.to(), f.Names):
		return "leak:doh"
	case l.IPv6 == config.LeakIPv6Block && f.Dst.IsValid() && !f.to().Unmap().Is4():
		return RuleIPv6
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
	case e.doh == config.BlockAlways && f.Port == 443 && config.IsDoH(f.to(), f.Names):
		return "dns:doh"
	}
	return ""
}

// OtherDNS is the tunnel for lookups no policy takes at a place (see
// config.PlaceOf), or "" to ask them directly. In connected mode a saved
// router resolves them by its own rules; alone, the device's own tunnels
// carry its policies there too, and so these lookups.
func (e *Engine) OtherDNS(at string) string {
	if at != "" && e.cfg.Mode != config.ModeIsolated {
		return ""
	}
	return e.cfg.OtherDNS
}

// SniffSNI reports whether connections with no known name go by the server
// name they begin with (config.Config.SniffSNI).
func (e *Engine) SniffSNI() bool { return e.cfg.SniffSNI }

// NoSuchName reports whether a lookup (f.Names[0], of f.App) is answered
// "no such name" by the device itself, and by whose word: a DoH resolver's
// name while DoH is refused for every app, or a canary name. The first
// policy that speaks for the app or takes the lookup, and chose for
// itself, decides; else the device-wide settings do.
func (e *Engine) NoSuchName(f Flow) (Verdict, bool) {
	v := Verdict{Action: config.ActionBlock, Matched: true, PolicyName: allApps}
	var on bool
	switch name := f.Names[0]; {
	case config.IsCanary(name):
		v.Rule, on = "dns:canary", e.canary
	case e.doHNames && config.IsDoHName(name):
		v.Rule, on = "dns:doh", true
	default:
		return Verdict{}, false
	}
	if p, choice := e.chooser(f, v.Rule); p != nil {
		on = choice
		v.Policy, v.PolicyName = p.p.ID, p.p.Name
	}
	if !on {
		return Verdict{}, false
	}
	return v, true
}

// RefusesLookup reports whether a drop: rule with blockdns=1 answers the
// lookup of f.Names[0] with "no such name", and whose. It does when a
// connection to the name would be blocked now, by that rule or by one of an
// earlier policy; not when an earlier policy takes the name. Only the name
// asked for counts, not what it is an alias of.
func (e *Engine) RefusesLookup(f Flow) (Verdict, bool) {
	if !e.dnsDrops {
		return Verdict{}, false
	}
	// What a connection to the name would do, without remembering it.
	f.Names, f.Lookup, f.Opening = f.Names[:1], false, false
	prof, _ := e.cfg.ProfileAt(f.At)
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) {
			continue
		}
		pl := e.cfg.PlaceOf(p.p, f.At)
		if f.KillOnly && !p.keeps(pl) {
			continue
		}
		var buf [4]*dest
		dests, plain := p.dests(f.App, buf[:0])
		if len(dests) == 0 {
			continue
		}
		switch _, what, _ := p.takes(dests, plain, f); what {
		case foundRoute:
			if pl.Action != config.ActionBlock {
				return Verdict{}, false
			}
		case foundDrop:
			for _, d := range dests {
				rule, ok := d.drop.BlocksLookup(f.Names[0], nil)
				if !ok {
					rule, ok = d.steps.refusesLookup(f)
				}
				if ok {
					return e.verdict(p, f, config.Place{Action: config.ActionBlock}, d.prefix+rule), true
				}
			}
		}
	}
	return Verdict{}, false
}

// UsesReverse reports whether a rule has matchreversedns=1.
func (e *Engine) UsesReverse() bool { return e.reverse }

// ReverseWays lists the policies for which the reverse DNS names of the
// flow's address can matter: those with a matchreversedns=1 rule for its app
// that come before the policy that takes the flow without them. Each is given
// by the verdict for what it routes, which says how to ask: only through its
// own tunnels, as the question tells which address is connected to. A policy
// that has none where the device is goes without such names.
func (e *Engine) ReverseWays(f Flow) []Verdict {
	if !e.reverse || len(f.Names) > 0 || !f.Dst.IsValid() || e.encryptedDNS(f) != "" && !f.KillOnly {
		return nil
	}
	f.Opening, f.Reverse = false, nil
	var ways []Verdict
	prof, _ := e.cfg.ProfileAt(f.At)
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) {
			continue
		}
		var buf [4]*dest
		dests, plain := p.dests(f.App, buf[:0])
		if len(dests) == 0 {
			continue
		}
		pl := e.cfg.PlaceOf(p.p, f.At)
		if f.KillOnly && !p.keeps(pl) {
			continue
		}
		if p.leak(f, pl.Action == config.ActionTunnel || pl.Action == config.ActionVia) != "" {
			break
		}
		_, what, _ := p.takes(dests, plain, f)
		if what == foundDrop || what == foundRoute {
			break
		}
		if what == foundNone && pl.Action == config.ActionTunnel && slices.ContainsFunc(dests, func(d *dest) bool { return d.steps.reverse }) {
			ways = append(ways, e.verdict(p, f, pl, ""))
		}
	}
	return ways
}

// chooser is the policy whose own choice about rule counts for the
// lookup f, and whether it refuses; nil: the device-wide setting counts.
func (e *Engine) chooser(f Flow, rule string) (*policy, bool) {
	prof, _ := e.cfg.ProfileAt(f.At)
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) {
			continue
		}
		var buf [4]*dest
		dests, plain := p.dests(f.App, buf[:0])
		if len(dests) == 0 {
			continue
		}
		own := p.choice(rule)
		if own != nil && plain && len(p.apps) > 0 {
			return p, *own
		}
		if _, what, _ := p.takes(dests, plain, f); what == foundRoute || what == foundDrop {
			if own != nil {
				return p, *own
			}
			return nil, false
		}
	}
	return nil, false
}

// verdict says where a matched flow goes, by what the policy does at
// the device's place.
func (e *Engine) verdict(p *policy, f Flow, pl config.Place, rule string) Verdict {
	v := Verdict{Policy: p.p.ID, PolicyName: p.p.Name, Rule: rule, Matched: true, Place: "away", WebRTC: config.On(p.p.Leak.WebRTC)}
	if f.At != "" {
		v.Place = e.routerName[f.At]
	}
	switch pl.Action {
	case config.ActionTunnel:
		v.Action = config.ActionTunnel
		v.Tunnels = p.p.Tunnels
		v.Country = p.p.Country
		v.KillSwitch = config.On(p.p.KillSwitch)
		v.DNSServer, v.Encrypted = p.p.Leak.Server(), p.p.Leak.Encrypted()
	case config.ActionVia:
		v.Action = config.ActionTunnel
		v.Via = e.routerName[pl.Via]
		if name, lacks := p.p.MissingRouterName(pl.Via); lacks && e.routerTunnel[pl.Via] == "" {
			v.Via = name
		}
		if t := e.routerTunnel[pl.Via]; t != "" {
			v.Tunnels = []string{t}
			v.ViaTunnel = t
		}
		if p.p.ViaFallback == config.FallbackBlock {
			v.KillSwitch = true
		} else {
			v.Tunnels = append(append([]string{}, v.Tunnels...), p.p.Tunnels...)
			v.Country = p.p.Country
			v.KillSwitch = config.On(p.p.KillSwitch)
		}
		v.DNSServer, v.Encrypted = p.p.Leak.Server(), p.p.Leak.Encrypted()
	case config.PlaceRouterPolicy:
		v.Action = config.ActionRouter
		v.RouterPolicy, v.RouterTunnel = pl.RouterPolicy, pl.RouterTunnel
		v.KillSwitch = config.On(p.p.KillSwitch)
	case config.ActionBlock:
		v.Action = config.ActionBlock
		v.Pretend = p.p.DropMode == config.DropPretend
	default: // direct, the router decides
		v.Action = config.ActionDirect
		v.RouterDecides = pl.Action == config.PlaceRouterDecides
	}
	return v
}
