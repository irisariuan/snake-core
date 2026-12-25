// Package ruleset answers what the rules of one policy do with a connection:
// route it, refuse it, leave it to later policies, or nothing. It is the part
// of the decision that is the same on every platform. Which policies apply (to
// an app, a device, a place), in which order, and what routing means there is
// for the platform to say.
//
// The order within a policy is the router's: exclusions, then drop: rules,
// then the rules that route (see Match). What if:, route: and drop[...]: rules
// remember between connections is in Sessions.
package ruleset

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
)

// Flow is a connection, or a name lookup, as the rules look at it.
type Flow struct {
	// Device is who opens it, for the rules that remember: "" this device,
	// else a device it serves. It is the same text for all addresses of a
	// device (its MAC address, say), as sessions are kept by it, and has no
	// line end.
	Device string
	// Names are the names Device looked the destination address up under, or
	// the one it names itself: the queried name first, then its CNAME chain.
	// Empty when the address was not learned from DNS. A router takes no
	// other device's lookup for it: session: rules route only the device
	// that asked, and here every name given counts.
	Names []string
	// Reverse are the reverse DNS names of Dst (package rdns), when there
	// are no Names. Only actions with matchreversedns=1 go by them.
	Reverse []string
	Dst     netip.Addr
	// Lead is the address a redirect: rule leads the flow to, once it is
	// known: drop: rules for addresses go by it then, not by Dst.
	Lead netip.Addr
	// Sessions is what if:, route: and drop[...]: rules remember; nil:
	// nothing is open and nothing was decided before.
	Sessions *Sessions
	// Opening: the connection is about to be opened, so what the rules
	// decide is remembered. Not set by who only asks.
	Opening bool
	// Lookup: the name is being looked up (there is no Dst yet).
	Lookup bool
	// PastDrops leaves the drop: rules for names out: where would the flow
	// go without them?
	PastDrops bool
	// NoSteps leaves the if:, route: and drop[...]: rules out, and with
	// them the sessions: only the plain rules count.
	NoSteps bool
	// Extensions is what the extensions of extension: rules said about the
	// flow. nil: they count as failed. With NoSteps they are not asked.
	Extensions *Said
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

// ASNPrefixes returns the ranges an autonomous system announces (nil
// when not known yet).
type ASNPrefixes func(asn int) *Prefixes

// Rules are the destination rules of one policy, or those one app has of its
// own in it. They do not change: compile new ones when the rules or the ranges
// of a network number do.
type Rules struct {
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

// Compile compiles destination rules. domains are lines of the rule format
// (package match) and exclusions of addresses, asns and cidrs what the policy
// routes besides. Lines that are no rules are left out. prefix stands before
// the rules' texts in answers; "" for a policy's plain rules.
func Compile(prefix string, domains []string, asns []int, cidrs []string, asn ASNPrefixes) *Rules {
	d := &Rules{prefix: prefix}
	domains, excl, _ := SplitExcluded(domains)
	for _, pfx := range excl {
		d.excl = append(d.excl, netRule{pfx: pfx, rule: "!" + pfx.String()})
	}
	d.set, _ = match.Compile(domains)
	// Left in the set, the names of these rules would match there without
	// going anywhere and hide the plain rules for them.
	d.steps = newSteps(d.set.Steps)
	d.set.Steps = nil
	// Apart, so that a lookup can go past them (Flow.PastDrops).
	if len(d.set.Drop) > 0 {
		d.drop = &match.Set{Drop: d.set.Drop}
		d.set.Drop = nil
	}
	d.shares = d.steps.shares()
	for _, s := range cidrs {
		if pfx, err := ParsePrefix(s); err == nil {
			d.nets = append(d.nets, netRule{pfx: pfx, rule: "cidr:" + pfx.String()})
		}
	}
	for _, n := range asns {
		d.nets = d.asnRule(d.nets, asn, n, "asn:")
	}
	for i, s := range d.set.DropCIDRs {
		if pfx, err := ParsePrefix(s); err == nil {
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
	d.routes = len(d.set.Include)+len(d.set.Session)+len(d.set.Redirects)+len(d.set.Extensions)+len(cidrs)+len(asns) > 0 || d.steps.route()
	return d
}

// Acts: there are destinations to route or to refuse. Comments do
// nothing, and exclusions only take away from the policy.
func (d *Rules) Acts() bool {
	s := d.set
	return d.routes || d.drop != nil || len(d.steps.list)+len(s.DropASNs)+len(s.DropCIDRs) > 0
}

// netRule is a rule for the addresses in pfx or, when set, in list.
type netRule struct {
	pfx  netip.Prefix
	list *Prefixes
	rule string
	drop string // a drop rule's type= ("": the policy's DropMode)
}

// asnRule adds the rule for network number n to rules, if its ranges are
// known.
func (d *Rules) asnRule(rules []netRule, asn ASNPrefixes, n int, prefix string) []netRule {
	d.asns = append(d.asns, n)
	if asn != nil {
		if list := asn(n); list != nil {
			return append(rules, netRule{list: list, rule: prefix + strconv.Itoa(n)})
		}
	}
	d.noList = append(d.noList, n)
	return rules
}

// Found is what rules say about a flow.
type Found int

const (
	None  Found = iota
	Leave       // an exclusion: the policy leaves the flow alone
	Drop
	Route
)

// Answer is what Match found.
type Answer struct {
	What Found
	Rule string // the rule that says so, for Drop and Route
	// DropType is the type= of a drop rule ("": as the policy drops).
	DropType string
	// To is where a redirect: rule leads: the flow goes to that name or
	// address instead.
	To string
	// Unsure is the extension: rule that would route the flow if its
	// extension had not failed; only with None.
	Unsure string
}

// Match finds the rule for the flow in the rules a policy has for its app, in
// the router's order: an exclusion in any of them leaves the flow to
// later policies, then drop rules come before include rules. if:, route:
// and drop[...]: rules do one or the other (steps); when they say nothing
// the other rules for the name do. A redirect: rule comes before all that
// route. An extension: rule is asked once nothing else refuses the flow, and
// routes what no other rule of the policy does. policy is what the sessions of its if:, route: and drop[...]: rules
// are kept by.
func Match(policy int, ds []*Rules, f Flow) Answer {
	var buf [4]match.Result
	res := buf[:0]
	for _, d := range ds {
		var r match.Result
		if len(f.Names) > 0 {
			r = d.match(f)
		}
		if r.Excluded != "" {
			return Answer{What: Leave}
		}
		if _, ok := inNets(d.excl, f.Dst); ok {
			return Answer{What: Leave}
		}
		res = append(res, r)
	}
	if len(f.Names) == 0 && len(f.Reverse) > 0 && excludes(ds, f.Reverse) {
		f.Reverse, f.leftOut = nil, true
	}
	// What the steps of each say.
	type said struct {
		rule string
		what Found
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
			if x.what == None && len(f.Names) == 0 && len(f.Reverse) > 0 && d.steps.reverse {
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
			return Answer{What: Drop, Rule: d.prefix + res[i].Rule, DropType: res[i].DropType}
		}
		if n := d.dropped(f.to()); n != nil {
			return Answer{What: Drop, Rule: d.prefix + n.rule, DropType: n.drop}
		}
		if say[i].what == Drop {
			return Answer{What: Drop, Rule: d.prefix + say[i].rule, DropType: say[i].drop}
		}
	}
	ext := extensions(ds, f)
	if ext.What == Drop {
		return ext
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
				if p.Browser { // of an older version: match.BrowserGone
					if f.PastDrops {
						continue
					}
					return Answer{What: Drop, Rule: d.prefix + p.Raw}
				}
				return Answer{What: Route, Rule: d.prefix + p.Raw, To: p.To}
			}
		}
	}
	for i, d := range ds {
		if say[i].what == Route {
			return Answer{What: Route, Rule: d.prefix + say[i].rule}
		}
		// A session: rule is a plain rule here: f.Names are what
		// f.Device looked up.
		if res[i].Matched {
			return Answer{What: Route, Rule: d.prefix + res[i].Rule}
		}
		if rule, ok := inNets(d.nets, f.Dst); ok {
			return Answer{What: Route, Rule: d.prefix + rule}
		}
	}
	return ext
}

// excludes: an exclusion has one of the names.
func excludes(ds []*Rules, names []string) bool {
	return slices.ContainsFunc(ds, func(d *Rules) bool { return d.set.Excludes(names...) })
}

// match finds the rule for the flow's names: exclusions first, then plain
// drop: rules, then the others.
func (d *Rules) match(f Flow) match.Result {
	r := d.set.MatchAny(f.Names...)
	if r.Excluded == "" && d.drop != nil && !f.PastDrops {
		if x := d.drop.MatchAny(f.Names...); x.Matched {
			return x
		}
	}
	return r
}

// dropped is the drop: rule for an address, or nil.
func (d *Rules) dropped(a netip.Addr) *netRule {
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

// Routes: there are destinations to route, not only some to refuse.
func (d *Rules) Routes() bool { return d.routes }

// Excludes: there are exclusions.
func (d *Rules) Excludes() bool { return len(d.set.Exclude)+len(d.excl) > 0 }

// BlocksDNS: a rule refuses lookups (blockdns=1, see RefusesLookup).
func (d *Rules) BlocksDNS() bool { return d.drop.BlocksDNS() || d.steps.blockDNS() }

// ReverseDNS: a rule goes by reverse DNS names (matchreversedns=1).
func (d *Rules) ReverseDNS() bool { return d.steps.reverse }

// Shares: a rule names a device or a group in share=, which Sessions do not
// know without Sessions.Member: such a session is then only for the device
// that caused it.
func (d *Rules) Shares() bool { return d.shares }

// ShareNames are the devices and groups the rules name in share=, each once.
func (d *Rules) ShareNames() []string {
	if !d.shares {
		return nil
	}
	var out []string
	add := func(o match.Opts) {
		for _, v := range o.Share {
			if !strings.EqualFold(v, match.ShareGlobal) && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	for _, st := range d.steps.list {
		if st.Drop != nil {
			add(st.Drop.Opts)
			continue
		}
		for _, b := range st.Route.Branches() {
			add(b.Opts)
		}
	}
	return out
}

// ASNs are the network numbers in the rules, Missing those whose ranges were
// not known: their rules do nothing. The lists are not to be changed.
func (d *Rules) ASNs() []int    { return d.asns }
func (d *Rules) Missing() []int { return d.noList }

// Remembers: there are if:, route: or drop[...]: rules, which go by Sessions.
func (d *Rules) Remembers() bool { return len(d.steps.list) > 0 }

// RefusesLookup is the rule with blockdns=1 that refuses the lookup of
// f.Names[0] with the connections open now, if one does. It looks at those
// rules only, not at exclusions: ask Match first, with the queried name alone
// and without Lookup and Opening, and this with the same flow when it says
// Drop.
func (d *Rules) RefusesLookup(f Flow) (rule string, ok bool) {
	if len(f.Names) == 0 {
		return "", false
	}
	rule, ok = d.drop.BlocksLookup(f.Names[0], nil)
	if !ok {
		rule, ok = d.steps.refusesLookup(f)
	}
	return d.prefix + rule, ok
}
