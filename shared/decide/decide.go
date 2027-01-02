// Package decide answers the one question the data path asks for every
// new connection: where does it go?
//
// It mirrors the router's precedence (snake, internal/sniproxy
// applicable + matchIn): first the policies that apply to the app are
// kept, in order, as the router keeps the policies that apply to the
// device; then the first of them whose rules match the destination wins.
package decide

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake-hiss/sitelist"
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
	// Unplaced: At is not known yet, as the network was not looked at since it
	// changed. Only rules in Hiss that ask for the network go by it.
	Unplaced bool
	// Lead is the address a redirect: rule leads the flow to, once it is
	// known: what refuses addresses (leak protection, drop: rules) goes by
	// it then, not by Dst.
	Lead netip.Addr
	// Into, if set, is the site that gets the flow in place of its own, as if
	// the rule that takes the flow were a redirect: rule leading there. Decide
	// does not look at it: that is for who opens the flow.
	Into string
	// Sessions is what if:, route: and drop[...]: rules remember; nil:
	// nothing is open and nothing was decided before.
	Sessions *Sessions
	// Opening: the connection is about to be opened, so what the rules
	// decide is remembered. Not set by who only asks.
	Opening bool
	// Again: no app begins anything, Snake itself connects or asks, for a
	// connection that is open or for nobody (ruleset.Flow.Again).
	Again bool
	// As, when not 0, is the policy that takes the flow though none of its
	// rules does (config.Leak.WebRTC), if it runs.
	As int
	// Unsure is what Decide said of a flow before As was set, when an
	// extension failed: it could have taken the flow. Used with As.
	Unsure *Verdict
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
	// Extensions is what extensions said about the flow (see Asks). nil, or
	// one that is not in it: it failed.
	Extensions *ruleset.Said
}

// flow is the flow as the rules of the policy look at it.
func (p *policy) flow(f Flow) ruleset.Flow {
	var facts func(string, map[string]*hiss.Node) (hiss.Value, bool)
	if p.rules.Hiss() {
		facts = p.facts(f)
	}
	return ruleset.Flow{
		Facts:  facts,
		Device: f.App.Device, Names: f.Names, Reverse: f.Reverse, Dst: f.Dst, Lead: f.Lead, Sessions: f.Sessions,
		Opening: f.Opening, Again: f.Again, Lookup: f.Lookup, PastDrops: f.pastDrops, NoSteps: f.NoSteps, Extensions: f.Extensions,
	}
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
	Rule string `json:"rule,omitempty"`
	// Against is a rule that says something else than Rule, where nothing tells which
	// counts, so it is blocked: one of them is from a rule list. Such rules are refused
	// when a person saves them (RefuseClashes), but not what a sync or a list that
	// changes by itself makes of them.
	Against string `json:"against,omitempty"`
	Matched bool   `json:"matched"` // false: no policy matched, the flow goes out directly
	// Unanswered is the first extension: rule whose extension failed and could
	// have changed the way ("": none), or a rule in Hiss that asks something that
	// is not known. The flow goes as if it had said no, or
	// the more protected way (Perhaps).
	Unanswered string `json:"unanswered,omitempty"`
	// Perhaps are the ways into a tunnel or to the router that the extensions
	// that failed could have chosen, in the order of the policies.
	Perhaps []Verdict `json:"-"`
	// Blocked: a lookup, and the connections to its name are refused. The
	// rest says where the lookup goes.
	Blocked bool `json:"-"`
	// Pretend: a blocked TCP connection is opened and never answered
	// (config.Policy.DropMode) instead of refused.
	Pretend bool `json:"pretend,omitempty"`
	// Cuts: it is blocked by a rule that also ends the connections that are
	// open already (engine: ledopen.go).
	Cuts bool `json:"-"`
	// WebRTC: the calls of the same app go this way too.
	WebRTC bool `json:"-"`
	// Redirect is the name or address to connect to instead (redirect:
	// rules); the lookup of its name goes the way of the policy's others.
	Redirect string `json:"redirect,omitempty"`
	// RedirectPort is the port to connect to there, 0: the same one. Else are the names
	// and addresses to try, in this order, if no connection to Redirect can be opened.
	RedirectPort int      `json:"redirect_port,omitempty"`
	Else         []string `json:"redirect_else,omitempty"`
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

// Leads says whether the redirect that v names leads to to, "" for a v without one.
func (v *Verdict) Leads(to string) bool {
	return to == v.Redirect || to != "" && slices.Contains(v.Else, to)
}

// Led is v with to, which it Leads to, as the one that is connected to first.
func (v Verdict) Led(to string) Verdict {
	if i := slices.Index(v.Else, to); i >= 0 {
		v.Else = append([]string{v.Redirect}, slices.Delete(slices.Clone(v.Else), i, i+1)...)
		v.Redirect = to
	}
	return v
}

type policy struct {
	p config.Policy
	// own is the policy's own switch, which counts while no profile
	// runs (a profile has its own set: config.Config.On).
	own bool
	// may: a change of the network can turn it on (counts).
	may bool
	// exit is the exit (config.Policy.ExitIn) that p is with. exits: the
	// policy has others in other profiles, each compiled as a policy of its
	// own, and this one runs only where it has this one.
	exit  string
	exits bool
	// apps are the apps the policy takes (not those only named for site
	// rules, route=false).
	apps, noApps []config.AppRule
	// rules are the policy's plain rules, for apps (or every app).
	rules *ruleset.Rules
	// base: the plain part of the policy covers something. It does not
	// when all the policy has are site rules for single apps: then other
	// apps are none of its business.
	base bool
	// scopes are the site rules for single apps, by app.
	scopes []scope
	// known are the apps that rules in Hiss name, by config.AppKey, and e tells
	// the names of the networks.
	known map[string][]config.AppRule
	left  *hiss.All // see leftOut
	e     *Engine
}

// scope is the site rules one app (or tag) has of its own.
type scope struct {
	apps  []config.AppRule
	rules *ruleset.Rules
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
			out = append(out, scope{l.apps, ruleset.Compile(k, l.domains, l.asns, l.cidrs, asn)})
		}
	}
	return out, unknown
}

// Engine is a compiled configuration. It is immutable: build a new one
// when the configuration or the ASN data changes.
type Engine struct {
	lifts map[string]bool // see Lifts
	pols  []policy
	cfg   *config.Config
	// The saved routers' tunnels (for via) and names, by key.
	routerTunnel, routerName map[string]string
	// Device-wide encrypted DNS modes (config.BlockPolicy/Always/Never).
	dot, doh string
	// NoNames are names answered "no such name" (DoH names when DoH is
	// refused for every app, canary names).
	doHNames, canary bool
	dns              *config.DNSMatcher // which servers and names those are about
	// dnsDrops: a rule has blockdns=1 (see RefusesLookup).
	dnsDrops bool
	// reverse: a rule has matchreversedns=1 (see ReverseWays).
	reverse bool
	// extensions: a policy has an extension: rule.
	extensions bool
	// cuts: see Cuts.
	cuts bool
	// rests are the policies that take nothing and have lines for HTTPS
	// interception (see Rest).
	rests []policy
	// between runs between the two looks of Decide, for tests.
	between func()
	// Unsupported lists rules the client cannot honour yet, as
	// "policy: rule" lines, for the UI to show.
	Unsupported []string
	// Shares are the policies with rules that are shared with other devices
	// by name (share=). Only the caller knows which devices there are.
	Shares []Share
	// ASNs are the network numbers the policies' rules name, sorted:
	// those the ASNPrefixes given to New should know.
	ASNs []int
}

// Share is a policy whose rules name devices in share=.
type Share struct {
	Policy string
	Names  []string
}

// New compiles the enabled policies. The configuration must be valid.
func New(c *config.Config, asn ASNPrefixes) *Engine { return NewCompiled(c, asn, nil) }

// NewCompiled is New for a program that keeps compiled rules, as long ones take
// a while on a router. rules returns those of a policy, by its id, which then
// count in place of its rules and lists in c; nil: compile these.
func NewCompiled(c *config.Config, asn ASNPrefixes, rules func(policy int) *ruleset.Rules) *Engine {
	e := &Engine{dot: c.BlockDoT, doh: c.BlockDoH, canary: c.CanaryOn(), dns: c.DNSLists.Matcher(), routerTunnel: map[string]string{}, routerName: map[string]string{}, lifts: map[string]bool{}}
	e.doHNames = e.doh == config.BlockAlways
	e.cfg = c
	for _, r := range c.Routers {
		e.routerTunnel[r.Key] = r.Tunnel
		e.routerName[r.Key] = r.Name
	}
	lifted := c.SwitchedOn()
	for _, p := range c.Policies {
		may := lifted[p.ID] && c.FolderOn(p)
		if !may && !c.MayRun(p) {
			continue
		}
		exits, ways := c.ExitsOn(p), c.Ways(p)
		if may {
			exits, ways = c.AllWays(p)
			for _, w := range ways {
				for _, id := range w.Tunnels {
					e.lifts[id] = true
				}
				places := []config.Place{c.PlaceOf(w, "")}
				for _, r := range c.Routers {
					places = append(places, c.PlaceOf(w, r.Key))
				}
				for _, pl := range places {
					if pl.Action == config.ActionVia && e.routerTunnel[pl.Via] != "" {
						e.lifts[e.routerTunnel[pl.Via]] = true
					}
				}
			}
		}
		own := p.Enabled
		if c.TakesNothing(p) && sitelist.Says(c.LinesInUse(p)) {
			e.rests = append(e.rests, policy{p: p, own: own})
		}
		p = ways[0]
		pol := policy{p: p, own: own, may: may, exit: exits[0], e: e}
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
		inHiss := config.IsHiss(p.Domains)
		domains, asns, cidrs := c.Rules(p)
		domains, scoped, _ := config.SplitAppSites(domains)
		if rules != nil {
			pol.rules = rules(p.ID)
		}
		switch {
		case pol.rules != nil:
			scoped = nil
		case inHiss:
			var bad string
			if p.AllTraffic && !p.AllTrafficRules && !config.IsNewer22(strings.Join(p.Domains, "\n")) { // saved, not used
				p.Domains, p.Lists = []string{"@rules 2"}, nil
			}
			if pol.rules, bad = compileHiss(c, p, asn); bad != "" {
				if p.AllTraffic && !p.AllTrafficRules {
					bad += " (with All Traffic the rules also say for which apps that is)"
				}
				e.Unsupported = append(e.Unsupported, p.Name+": its rules have a mistake, so it blocks all that it is for: "+bad)
			} else if pol.known = config.HissApps(pol.rules.Set()); p.AllTraffic && config.IsNewer22(strings.Join(p.Domains, "\n")) {
				pol.rules = pol.rules.AllTraffic(p.AllTrafficRules)
			} else if len(pol.known) > 0 && config.IsNewer22(strings.Join(p.Domains, "\n")) {
				pol.left = leftOut(pol.rules.Set())
			}
		default:
			pol.rules = ruleset.Compile("", domains, asns, cidrs, asn)
		}
		if err := c.TabError(p); err != nil && !p.MITMHeld {
			e.Unsupported = append(e.Unsupported, p.Name+": its MITM rules have a mistake, so it opens no site: "+err.Error())
		}
		if pol.rules.Hiss() {
			if pol.known == nil {
				pol.known = config.HissApps(pol.rules.Set())
			}
			for _, n := range e.networks(pol.rules.Set()) {
				e.Unsupported = append(e.Unsupported, p.Name+": network("+strconv.Quote(n)+"): no saved router has this name, and other networks are not known yet. What it blocks is blocked on all of them")
			}
			for _, s := range pol.rules.Switches() {
				if err := c.BadSwitch(p, s, c.AwayProfiles()...); err != nil {
					e.Unsupported = append(e.Unsupported, p.Name+": "+err.Error())
				}
			}
			for _, n := range ruleset.Turns(pol.rules.Set()) {
				if _, k := c.PolicyNamed(n); k == 0 {
					e.Unsupported = append(e.Unsupported, p.Name+": turn_on or turn_off "+strconv.Quote(n)+": no policy has this name")
				} else if k > 1 {
					e.Unsupported = append(e.Unsupported, p.Name+": turn_on or turn_off "+strconv.Quote(n)+": several policies have this name, so none is turned on or off")
				}
			}
		}
		var unknown []string
		pol.scopes, unknown = newScopes(scoped, tagged, asn)
		for _, t := range unknown {
			e.Unsupported = append(e.Unsupported, p.Name+": "+config.UnknownTag(t).Error())
		}
		pol.base = len(pol.apps) > 0 || p.AllTraffic || pol.rules.Acts() || !limited && len(scoped) == 0
		noList := slices.Clone(pol.rules.Missing())
		e.dnsDrops = e.dnsDrops || pol.rules.BlocksDNS()
		e.reverse = e.reverse || pol.rules.ReverseDNS()
		e.extensions = e.extensions || len(pol.rules.Extensions()) > 0
		e.cuts = e.cuts || pol.rules.Cuts()
		e.ASNs = append(e.ASNs, pol.rules.ASNs()...)
		for _, s := range pol.scopes {
			noList = append(noList, s.rules.Missing()...)
			e.dnsDrops = e.dnsDrops || s.rules.BlocksDNS()
			e.ASNs = append(e.ASNs, s.rules.ASNs()...)
		}
		if len(noList) > 0 {
			slices.Sort(noList)
			var names []string
			for _, n := range slices.Compact(noList) {
				names = append(names, "asn:"+strconv.Itoa(n))
			}
			e.Unsupported = append(e.Unsupported, p.Name+": "+strings.Join(names, ", ")+": not applied until the address list is downloaded")
		}
		if pol.rules.ReverseDNS() && !slices.ContainsFunc(ways, func(w config.Policy) bool { return c.PlaceOf(w, "").Action == config.ActionTunnel }) {
			e.Unsupported = append(e.Unsupported, p.Name+": matchreversedns= is not applied: the policy has no tunnel of its own to ask for the name through")
		}
		if pol.rules.Shares() {
			e.Shares = append(e.Shares, Share{p.Name, pol.rules.ShareNames()})
		}
		// The policy once for each exit it has in some profile: only one of
		// them runs at a time.
		for i, w := range ways {
			pol.p, pol.exit, pol.exits = w, exits[i], len(ways) > 1
			e.pols = append(e.pols, pol)
		}
	}
	slices.Sort(e.ASNs)
	e.ASNs = slices.Compact(e.ASNs)
	return e
}

// exitIn: it is the one of the policy's exits that counts in the profile.
func (p *policy) exitIn(prof *config.Profile) bool {
	return !p.exits || p.p.ExitIn(prof) == p.exit
}

// runs: the policy is on, by the profile that runs or its own switch.
func (p *policy) runs(prof *config.Profile) bool {
	if !p.exitIn(prof) {
		return false
	}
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
func (p *policy) dests(a config.App, out []*ruleset.Rules) (_ []*ruleset.Rules, plain bool) {
	if anyApp(p.noApps, a) {
		return out, false
	}
	if p.base && (len(p.apps) == 0 || anyApp(p.apps, a)) {
		out, plain = append(out, p.rules), true
	}
	for i := range p.scopes {
		if s := &p.scopes[i]; anyApp(s.apps, a) {
			out = append(out, s.rules)
		}
	}
	// Exclusions for every app hold for an app's own sites too.
	if !p.base && len(p.apps) == 0 && len(out) > 0 && p.rules.Excludes() {
		out = append(out, p.rules)
	}
	return out, plain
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
//
// Where an extension failed it goes on as if that had said no, in everything:
// what a no gives is never made more open. What a yes would have given is
// added to the verdict (Perhaps).
func (e *Engine) decide(f Flow, wide *string) Verdict {
	var y asked
	v := e.walk(f, wide, &y)
	if f.As != 0 && f.Unsure != nil {
		y = asked{f.Unsure.Unanswered, f.Unsure.Perhaps}
	}
	v.Unanswered, v.Perhaps = y.rule, y.ways
	return v
}

// asked is what the extensions that failed could have changed.
type asked struct {
	rule string
	ways []Verdict
}

// Likely is where a flow goes when all tunnels work: v, or a way of Perhaps
// that is more protected (engine: weighLocked).
func (v Verdict) Likely(lookup bool) Verdict {
	pick := func(only bool) *Verdict {
		for i := range v.Perhaps {
			if w := &v.Perhaps[i]; (w.KillSwitch || !only) && !(lookup && w.Action == config.ActionRouter) {
				return w
			}
		}
		return nil
	}
	refused := v.Action == config.ActionBlock && !lookup
	if refused || v.KillSwitch {
		return v
	}
	w := pick(true)
	if w == nil && v.Action != config.ActionTunnel && (v.Action != config.ActionRouter || lookup) {
		w = pick(false)
	}
	if w == nil {
		return v
	}
	return *w
}

// walk goes through the policies. y is told what extensions that failed could
// have changed.
func (e *Engine) walk(f Flow, wide *string, y *asked) Verdict {
	prof, _ := e.cfg.ProfileAt(f.At)
	// blocked is what refuses the connections to a name being looked up.
	// Its lookup goes on to the rules after that one: a tunnel that takes
	// the other traffic takes it too, or the blocked name alone would be
	// asked past it. Only a tunnel: else it stays the blocking policy's.
	var blocked *Verdict
	for i := range e.pols {
		p := &e.pols[i]
		if !p.counts(prof, f) {
			continue
		}
		if f.As != 0 && (f.As != p.p.ID || !config.On(p.p.Leak.WebRTC)) {
			continue
		}
		var buf [4]*ruleset.Rules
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
		some, names := p.about(f)
		if own != nil && plain && names {
			if *own {
				// No later policy allows it, also when this one does
				// not use a tunnel and so has no leak protection.
				return e.refuse(p, f, "leak:"+strings.TrimPrefix(*wide, "dns:"))
			}
			*wide = ""
		}
		if rule := p.leak(e.dns, f, tunnelled); rule != "" && some {
			return e.refuse(p, f, rule)
		}
		r := p.takes(dests, plain, f)
		if (r.What == ruleset.Drop || r.What == ruleset.Route) && own != nil && !*own {
			*wide = ""
		}
		if f.Lookup && (r.What == ruleset.Drop || r.What == ruleset.Route && pl.Action == config.ActionBlock) {
			if blocked == nil {
				v := e.verdict(p, f, config.Place{Action: config.ActionBlock}, r.Rule)
				v.Against = r.Against
				if r.What == ruleset.Drop {
					v.Pretend = match.Pretends(r.DropType, v.Pretend)
				}
				blocked = &v
			}
			if pl.Action == config.ActionBlock {
				continue
			}
			past := f
			past.pastDrops = true
			r = p.takes(dests, plain, past)
		}
		switch r.What {
		case ruleset.Drop:
			v := e.verdict(p, f, config.Place{Action: config.ActionBlock}, r.Rule)
			v.Against = r.Against
			v.Pretend = match.Pretends(r.DropType, v.Pretend)
			v.Cuts = r.Cuts
			return v
		case ruleset.Route:
			if r.Rule == RuleAll && pl.Action == config.PlaceRouterPolicy && config.Private(f.Dst) {
				// The router's policies leave private addresses alone
				// too: it knows its networks and sends these there.
				pl = config.Place{Action: config.PlaceRouterDecides}
			}
			v := e.verdict(p, f, pl, r.Rule)
			if blocked != nil && v.Action != config.ActionTunnel {
				return *blocked
			}
			v.Blocked = blocked != nil
			if v.Action != config.ActionBlock && !v.Blocked {
				v.Redirect, v.RedirectPort, v.Else = r.To, r.Port, r.Else()
			}
			return v
		}
		if f.As != 0 && r.What != ruleset.Leave {
			return e.verdict(p, f, pl, "leak:webrtc")
		}
		if r.Unsure != "" && f.As == 0 {
			y.rule = cmp.Or(y.rule, r.Unsure)
			v := e.verdict(p, f, pl, r.Unsure)
			allows := *wide == "" || own != nil && !*own
			if allows && (v.Action == config.ActionTunnel || v.Action == config.ActionRouter && blocked == nil) {
				v.Unanswered, v.Blocked = r.Unsure, blocked != nil
				y.ways = append(y.ways, v)
			}
		}
		// A later policy can still match it.
	}
	if blocked != nil {
		return *blocked
	}
	return Verdict{Action: config.ActionDirect}
}

// Asks is the extension that has to be asked before f can be decided, "" if
// none is left: call it, put the answer into f.Extensions (not nil) and call
// Asks again until it is "". Then f.Extensions.Asks has the question to a function
// of an extension, if there is one. (Package ask does all of this.) Asking is not done here, as a script takes time
// and Decide is called with locks held. Decide never asks: an extension without
// an answer counts as failed. Nothing is remembered.
func (e *Engine) Asks(f Flow) string {
	if !e.extensions {
		return ""
	}
	f.Opening = false
	f.Extensions.Needs()
	e.Decide(f)
	return f.Extensions.Needs()
}

// Cuts reports whether connections that are open can end because a drop fits them now, as
// each says from version 2.2 of the rules on: as the rules are others now, or by the time of
// day, a variable or what was opened before.
func (e *Engine) Cuts() bool { return e.cuts }

// Covers reports whether the policy with this id is for the app, whatever site it connects to.
func (e *Engine) Covers(id int, app config.App) bool {
	return slices.ContainsFunc(e.pols, func(p policy) bool {
		if p.p.ID != id {
			return false
		}
		dests, plain := p.dests(app, nil)
		return plain || len(dests) > 0
	})
}

// UsesExtensions reports whether a policy has an extension: rule, or a use line.
func (e *Engine) UsesExtensions() bool { return e.extensions }

// Place is the name of the saved router whose key is at, "" for none.
func (e *Engine) Place(at string) string { return e.routerName[at] }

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

// takes says whether the policy takes the flow, and by which rule, as
// ruleset.Match. dests and plain are what p.dests gave for its app.
func (p *policy) takes(dests []*ruleset.Rules, plain bool, f Flow) ruleset.Answer {
	r := ruleset.Match(p.p.ID, dests, p.flow(f))
	if r.What != ruleset.None || !plain {
		return r
	}
	// Apps only: the whole app.
	if len(p.apps) > 0 && !p.rules.Routes() && !p.p.AllTraffic {
		return ruleset.Answer{What: ruleset.Route, Rule: "app"}
	}
	// Everything, but the networks the device is on. A name lookup (no
	// address) is taken too, so names resolve where the traffic goes.
	if p.p.AllTraffic && p.takesAll(f) == hiss.YesSure && !(f.Dst.IsValid() && (config.LinkOnly(f.Dst) || f.Near && config.Private(f.Dst))) {
		return ruleset.Answer{What: ruleset.Route, Rule: RuleAll}
	}
	return r
}

// leak names the leak protection rule of the policy that refuses the
// flow, or "". It covers every connection of the policy's apps (of every
// app when the policy names none), like the router's covers its devices.
// An app that only has site rules of its own is one of them: a lookup
// or connection the policy cannot read would get past those rules.
func (p *policy) leak(dns *config.DNSMatcher, f Flow, tunnelled bool) string {
	l := p.p.Leak
	if !tunnelled || f.Network == "" {
		return ""
	}
	switch {
	case config.On(l.BlockDoT) && f.Port == 853:
		return "leak:dot"
	case config.On(l.BlockQUIC) && f.Network == "udp" && f.Port == 443:
		return "leak:quic"
	case config.On(l.BlockDoH) && f.Port == 443 && dns.DoH(f.to(), f.Names):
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
	case e.doh == config.BlockAlways && f.Port == 443 && e.dns.DoH(f.to(), f.Names):
		return "dns:doh"
	}
	return ""
}

// Rest is the policy whose lines HTTPS interception goes by for connections
// that no policy takes at a place: the first one on that takes nothing itself
// (config.Policy.TakesNothing). 0: there is none.
func (e *Engine) Rest(at string) int {
	if len(e.rests) == 0 {
		return 0
	}
	prof, _ := e.cfg.ProfileAt(at)
	for i := range e.rests {
		if e.rests[i].runs(prof) {
			return e.rests[i].p.ID
		}
	}
	return 0
}

// AnyOpener reports whether HTTPS interception may go by a policy that on is
// true of, for some connection of the app at a place: one that can take it,
// or Rest (0: none).
func (e *Engine) AnyOpener(app config.App, at string, on func(policy int) bool) bool {
	if on(e.Rest(at)) {
		return true
	}
	prof, _ := e.cfg.ProfileAt(at)
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) || !on(p.p.ID) {
			continue
		}
		var buf [4]*ruleset.Rules
		if dests, _ := p.dests(app, buf[:0]); len(dests) > 0 && p.isAbout(Flow{App: app, At: at}) {
			return true
		}
	}
	return false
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
	said := func(rule string, on bool) (Verdict, bool) {
		v := Verdict{Action: config.ActionBlock, Matched: true, PolicyName: allApps, Rule: rule}
		if p, choice := e.chooser(f, rule); p != nil {
			on = choice
			v.Policy, v.PolicyName = p.p.ID, p.p.Name
		}
		if !on {
			return Verdict{}, false
		}
		return v, true
	}
	name := f.Names[0]
	if e.dns.Canary(name) {
		if v, ok := said("dns:canary", e.canary); ok {
			return v, true
		}
	}
	// The person's lists can have a name in both.
	if e.doHNames && e.dns.DoHName(name) {
		return said("dns:doh", true)
	}
	return Verdict{}, false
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
		if !p.counts(prof, f) {
			continue
		}
		pl := e.cfg.PlaceOf(p.p, f.At)
		if f.KillOnly && !p.keeps(pl) {
			continue
		}
		var buf [4]*ruleset.Rules
		dests, plain := p.dests(f.App, buf[:0])
		if len(dests) == 0 {
			continue
		}
		switch p.takes(dests, plain, f).What {
		case ruleset.Route:
			if pl.Action != config.ActionBlock {
				return Verdict{}, false
			}
		case ruleset.None:
			// A rule in Hiss can start with the lookup (on lookup), and so take the
			// connections that follow.
			look := Flow{App: f.App, At: f.At, Unplaced: f.Unplaced, Names: f.Names, Lookup: true, Sessions: f.Sessions}
			if pl.Action != config.ActionBlock && p.rules.RoutesByLookup(p.p.ID, p.flow(look)) {
				return Verdict{}, false
			}
		case ruleset.Drop:
			for _, d := range dests {
				if rule, ok := d.RefusesLookup(p.p.ID, p.flow(f)); ok {
					return e.verdict(p, f, config.Place{Action: config.ActionBlock}, rule), true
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
		if !p.counts(prof, f) {
			continue
		}
		var buf [4]*ruleset.Rules
		dests, plain := p.dests(f.App, buf[:0])
		if len(dests) == 0 {
			continue
		}
		pl := e.cfg.PlaceOf(p.p, f.At)
		if f.KillOnly && !p.keeps(pl) {
			continue
		}
		if p.leak(e.dns, f, pl.Action == config.ActionTunnel || pl.Action == config.ActionVia) != "" && p.isAbout(f) {
			break
		}
		r := p.takes(dests, plain, f)
		what := r.What
		if what == ruleset.Drop || what == ruleset.Route {
			break // for the last: it may take the flow
		}
		if what == ruleset.None && pl.Action == config.ActionTunnel && slices.ContainsFunc(dests, (*ruleset.Rules).ReverseDNS) {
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
		if !p.counts(prof, f) {
			continue
		}
		var buf [4]*ruleset.Rules
		dests, plain := p.dests(f.App, buf[:0])
		if len(dests) == 0 {
			continue
		}
		own := p.choice(rule)
		if _, names := p.about(f); own != nil && plain && names {
			return p, *own
		}
		if what := p.takes(dests, plain, f).What; what == ruleset.Route || what == ruleset.Drop {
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
