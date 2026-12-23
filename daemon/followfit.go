package daemon

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/follow"
)

// What a followed router's policies are on this device. They are made again
// from the router's last answer each time a configuration is saved (fit), so
// no app, also one that does not know of it, changes them by accident.
//
//	router's policy             on this device, away from the router
//	its tunnels, by name        the device's own tunnels of those names, or
//	                            those the person chose for them
//	none of them is here        through the router, when the device has a
//	                            tunnel to it, else refused
//	for all of its devices'     all traffic
//	traffic
//
// On the router's own network the router does its work itself. A tunnel
// that this device lacks never makes traffic go out directly: the kill
// switch is on then.

// Choices for a tunnel of the router (followed.Tunnels) that are no tunnel
// of the device. A tunnel's id has no slash.
const (
	followVia   = "/via"   // through the router
	followBlock = "/block" // refused
)

// followed is what the device keeps of a router it follows.
type followed struct {
	Profile int `json:"profile"` // the profile's id; 0: not made yet
	// IDs are the ids here of the router's policies, by theirs, Names their
	// names here and On whether they were on at the router.
	IDs   map[int]int    `json:"ids,omitempty"`
	Names map[int]string `json:"names,omitempty"`
	On    map[int]bool   `json:"on,omitempty"`
	// Lists are the names here of the router's rule lists, by theirs.
	Lists map[string]string `json:"lists,omitempty"`
	// Tunnels are what the person chose for the router's tunnels, by their
	// ids: a tunnel of the device, followVia or followBlock.
	Tunnels map[string]string `json:"tunnels,omitempty"`

	Rev      string          `json:"rev,omitempty"` // of Policies
	Policies follow.Policies `json:"policies"`
	// State is the router's last word (follow.OK, Waiting or Refused), and
	// Problem why its last policies are not used here.
	State   string    `json:"state"`
	Problem string    `json:"problem,omitempty"`
	Checked time.Time `json:"checked,omitzero"`
	Changed time.Time `json:"changed,omitzero"`
}

// clone copies what fit and the callers change; the router's policies are
// only ever replaced.
func (f *followed) clone() *followed {
	c := *f
	c.IDs, c.Names, c.On = maps.Clone(f.IDs), maps.Clone(f.Names), maps.Clone(f.On)
	c.Lists, c.Tunnels = maps.Clone(f.Lists), maps.Clone(f.Tunnels)
	return &c
}

func cloneFollowed(m map[string]*followed) map[string]*followed {
	out := make(map[string]*followed, len(m))
	for k, f := range m {
		out[k] = f.clone()
	}
	return out
}

// fit returns cfg with the policies of the followed routers as they are to
// be, and what is followed after that: no longer a router whose profile the
// person deleted (its policies go too), nor one that is not saved any more
// (they stay, as the person's own). cfg and states are not changed.
func fit(cfg *config.Config, states map[string]*followed) (*config.Config, map[string]*followed) {
	out := *cfg
	out.Policies, out.Profiles, out.RuleLists = slices.Clone(cfg.Policies), slices.Clone(cfg.Profiles), slices.Clone(cfg.RuleLists)
	marked := map[int]bool{} // policies an app knows to be a router's
	for i := range out.Policies {
		if out.Policies[i].From != nil {
			marked[out.Policies[i].ID] = true
			out.Policies[i].From = nil
		}
	}
	for i := range out.RuleLists {
		out.RuleLists[i].From = nil
	}
	for i := range out.Profiles {
		out.Profiles[i].From = nil
		out.Profiles[i].Policies = slices.Clone(out.Profiles[i].Policies)
	}
	states = cloneFollowed(states)
	if len(states) == 0 {
		return &out, states
	}
	if !out.ProfileSwitches {
		// Validate would take all that are off by their own switch, as the
		// followed ones are, out of the profiles: do it for the others.
		off := map[int]bool{}
		for _, p := range out.Policies {
			off[p.ID] = !p.Enabled
		}
		for _, f := range states {
			for _, id := range f.IDs {
				delete(off, id)
			}
		}
		for i := range out.Profiles {
			out.Profiles[i].Policies = slices.DeleteFunc(out.Profiles[i].Policies, func(id int) bool { return off[id] })
		}
		out.ProfileSwitches = true
	}
	for _, key := range slices.Sorted(maps.Keys(states)) {
		f := states[key]
		saved, ok := out.SavedRouter(key)
		_, there := out.Profile(f.Profile)
		if f.Profile != 0 && !there && !slices.ContainsFunc(out.Policies, func(p config.Policy) bool { return f.has(p.ID) }) {
			// Neither the profile nor a policy: an app saved a copy from
			// before there were any.
			f.Profile, f.IDs, there = 0, nil, true
		}
		switch {
		case !ok:
			f.leave(&out, key)
			delete(states, key)
		case f.Profile != 0 && !there:
			f.Policies = follow.Policies{}
			f.put(&out, saved, marked)
			delete(states, key)
		default:
			f.put(&out, saved, marked)
		}
	}
	return &out, states
}

// has reports whether the policy with this id here is one of the router's.
func (f *followed) has(id int) bool {
	for _, x := range f.IDs {
		if x == id {
			return true
		}
	}
	return false
}

// leave makes the policies the person's own when the router is not saved any
// more: what went through it is refused, never sent out directly.
func (f *followed) leave(cfg *config.Config, key string) {
	for i := range cfg.Policies {
		p := &cfg.Policies[i]
		if !f.has(p.ID) {
			continue
		}
		p.AtRouters = maps.Clone(p.AtRouters)
		delete(p.AtRouters, key)
		if p.Action == config.ActionVia && p.Via == key {
			p.Action, p.Via, p.ViaFallback = config.ActionBlock, "", ""
		}
		if p.OtherRouters.Action == config.ActionVia && p.OtherRouters.Via == key {
			p.OtherRouters = config.Place{Action: config.ActionBlock}
		}
	}
}

// put puts the router's policies, lists and profile in cfg.
func (f *followed) put(cfg *config.Config, saved config.Router, marked map[int]bool) {
	name := saved.Name
	if strings.TrimSpace(name) == "" {
		name = "Router"
	}
	f.putLists(cfg, saved.Key, name)

	at, next := map[int]int{}, 1
	for i, p := range cfg.Policies {
		at[p.ID] = i
		next = max(next, p.ID+1)
	}
	for _, id := range f.IDs {
		next = max(next, id+1)
	}
	// Where the followed policies are now, in the list's order. One that has
	// another name and no mark is the person's: an app that does not know of
	// following deleted ours and gave its number to a new one.
	var slots []int
	folder := ""
	for rid, id := range f.IDs {
		if i, ok := at[id]; ok && (marked[id] || cfg.Policies[i].Name == f.Names[rid]) {
			slots = append(slots, i)
		} else {
			delete(f.IDs, rid)
		}
	}
	slices.Sort(slots)
	if len(slots) > 0 {
		folder = cfg.Policies[slots[0]].Folder
	} else {
		folder = freeLabel(name, func(n string) bool {
			return slices.ContainsFunc(cfg.Folders, func(x config.Folder) bool { return x.Name == n }) ||
				slices.ContainsFunc(cfg.Policies, func(x config.Policy) bool { return x.Folder == n })
		})
	}

	prof, _ := cfg.Profile(f.Profile)
	member := func(id int) bool { return prof != nil && prof.Has(id) }
	var made []config.Policy
	var members []int
	ids, names, on := map[int]int{}, map[int]string{}, map[int]bool{}
	for _, rp := range f.Policies.Policies {
		p := f.policy(cfg, saved, rp)
		id, had := f.IDs[rp.ID]
		if had {
			// The switches and the place in the list are the person's.
			now := cfg.Policies[at[id]]
			p.ID, p.Enabled, p.Folder = id, now.Enabled, now.Folder
		} else {
			p.ID, p.Folder = next, folder
			next++
		}
		runs := rp.Enabled
		if had && f.On[rp.ID] == rp.Enabled {
			runs = member(id)
		}
		if runs {
			members = append(members, p.ID)
		}
		made = append(made, p)
		ids[rp.ID], names[rp.ID], on[rp.ID] = p.ID, p.Name, rp.Enabled
	}
	old := map[int]bool{}
	for _, id := range f.IDs {
		old[id] = true
	}
	f.IDs, f.Names, f.On = ids, names, on

	// They take the places they have, in the router's order; new ones come
	// behind the last of them.
	var list []config.Policy
	n := 0
	for i, p := range cfg.Policies {
		if !slices.Contains(slots, i) {
			list = append(list, p)
			continue
		}
		if n < len(made) {
			list = append(list, made[n])
			n++
		}
		if i == slots[len(slots)-1] {
			list = append(list, made[n:]...)
			n = len(made)
		}
	}
	cfg.Policies = append(list, made[n:]...)
	f.dropLists(cfg)

	if f.Profile != 0 && prof == nil {
		return // the person deleted it
	}
	if prof == nil {
		id := 1
		for _, p := range cfg.Profiles {
			id = max(id, p.ID+1)
		}
		cfg.Profiles = append(cfg.Profiles, config.Profile{ID: id, Name: freeLabel(name, func(n string) bool {
			return slices.ContainsFunc(cfg.Profiles, func(x config.Profile) bool { return strings.EqualFold(strings.TrimSpace(x.Name), n) })
		})})
		prof, f.Profile = &cfg.Profiles[len(cfg.Profiles)-1], id
	}
	prof.From = &config.Origin{Router: saved.Key}
	prof.Policies = append(slices.DeleteFunc(prof.Policies, func(id int) bool { return old[id] }), members...)
}

// freeLabel is name, with a number when it is taken.
func freeLabel(name string, taken func(string) bool) string {
	name = strings.TrimSpace(name)
	try := name
	for n := 2; taken(try); n++ {
		try = fmt.Sprintf("%s %d", name, n)
	}
	return try
}

// putLists puts the router's rule lists in cfg.
func (f *followed) putLists(cfg *config.Config, key, router string) {
	index := func(name string) int {
		return slices.IndexFunc(cfg.RuleLists, func(l config.RuleList) bool { return l.Name == name })
	}
	if f.Lists == nil {
		f.Lists = map[string]string{}
	}
	for _, l := range f.Policies.Lists {
		here, ok := f.Lists[l.Name]
		if !ok {
			here = l.Name
			if index(here) >= 0 {
				here = freeLabel(l.Name+" ("+router+")", func(n string) bool { return index(n) >= 0 })
			}
			f.Lists[l.Name] = here
		}
		made := config.RuleList{Name: here, Description: l.Description, Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs, From: &config.Origin{Router: key, Name: l.Name}}
		if i := index(here); i >= 0 {
			cfg.RuleLists[i] = made
		} else {
			cfg.RuleLists = append(cfg.RuleLists, made)
		}
	}
}

// dropLists takes the lists away that the router's policies do not use any
// more, but for one that a policy of the person uses.
func (f *followed) dropLists(cfg *config.Config) {
	for theirs, here := range f.Lists {
		if slices.ContainsFunc(f.Policies.Lists, func(l follow.List) bool { return l.Name == theirs }) {
			continue
		}
		delete(f.Lists, theirs)
		if !slices.ContainsFunc(cfg.Policies, func(p config.Policy) bool { return slices.Contains(p.Lists, here) }) {
			cfg.RuleLists = slices.DeleteFunc(cfg.RuleLists, func(l config.RuleList) bool { return l.Name == here })
		}
	}
}

// tunnel is what a tunnel of the router is here: a tunnel of the device,
// followVia or followBlock.
func (f *followed) tunnel(cfg *config.Config, saved config.Router, t follow.Tunnel) string {
	choice := f.Tunnels[t.ID]
	if _, ok := cfg.Tunnel(choice); ok || choice == followBlock {
		return choice
	}
	if choice != followVia {
		name := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
		for _, own := range cfg.Tunnels {
			if t.Name != "" && name(own.Name) == name(t.Name) {
				return own.ID
			}
		}
	}
	if saved.Tunnel != "" {
		return followVia
	}
	return followBlock
}

// policy is a policy of the router on this device, without its id and what
// the person sets.
func (f *followed) policy(cfg *config.Config, saved config.Router, rp follow.Policy) config.Policy {
	p := config.Policy{Name: rp.Name, Country: rp.Country, DropMode: rp.DropMode,
		Domains: rp.Domains, ASNs: rp.ASNs, CIDRs: rp.CIDRs, Leak: followLeak(rp.Leak),
		AtRouters: map[string]config.Place{saved.Key: {Action: config.PlaceRouterDecides}},
		From:      &config.Origin{Router: saved.Key, ID: rp.ID}}
	if rp.Selection != "" && rp.Selection != config.SelectPriority {
		p.Selection = config.SelectLatency
	}
	for _, n := range rp.Lists {
		p.Lists = append(p.Lists, cmp.Or(f.Lists[n], n))
	}
	if rp.Whole {
		if !hasRules(rp) {
			p.AllTraffic = true
		} else {
			p.Domains = slices.Concat(p.Domains, wholeDomains)
			p.CIDRs = slices.Concat(p.CIDRs, wholeCIDRs)
		}
	}
	kill, via := rp.KillSwitch, false
	for _, t := range rp.Tunnels {
		switch id := f.tunnel(cfg, saved, t); id {
		case followVia:
			kill, via = true, true
		case followBlock:
			kill = true
		default:
			if !slices.Contains(p.Tunnels, id) {
				p.Tunnels = append(p.Tunnels, id)
			}
		}
	}
	switch {
	case len(p.Tunnels) > 0:
		p.Action = config.ActionTunnel
		p.OtherRouters = config.Place{Action: config.ActionTunnel}
	case via:
		p.Action, p.Via, p.ViaFallback = config.ActionVia, saved.Key, config.FallbackBlock
		p.OtherRouters = config.Place{Action: config.ActionVia, Via: saved.Key}
		if rp.Offered {
			// By name, so away the device can go straight to the policy's
			// server on a pass (awayDirects).
			p.AtRouters[saved.Key] = config.Place{Action: config.PlaceRouterPolicy, RouterPolicy: rp.Name}
		}
	default:
		p.Action, kill = config.ActionBlock, true
		p.OtherRouters = config.Place{Action: config.ActionBlock}
	}
	p.KillSwitch = config.Ptr(kill)
	return p
}

// A policy that takes all traffic of its devices can have drop: rules on the
// router. Here that is rules for everything beside them: names for the
// lookups, address ranges for the connections.
var (
	wholeDomains = []string{"**"}
	wholeCIDRs   = []string{"0.0.0.0/0", "::/0"}
)

func hasRules(rp follow.Policy) bool {
	return len(rp.Domains)+len(rp.ASNs)+len(rp.CIDRs)+len(rp.Lists) > 0
}

// followLeak sets every field, so that no folder or global setting of the
// device takes part.
func followLeak(l follow.Leak) config.Leak {
	out := config.Leak{DNSServer: l.DNSServer, DNSProtocol: l.DNSProtocol, DNSTLSName: l.DNSTLSName, DNSDoHPath: l.DNSDoHPath,
		BlockDoT: config.Ptr(l.BlockDoT), OwnDoT: true, BlockDoH: config.Ptr(l.BlockDoH), OwnDoH: true,
		BlockQUIC: config.Ptr(l.BlockQUIC), WebRTC: config.Ptr(l.WebRTC), IPv6: config.LeakIPv6Tunnel}
	if l.DNSServer == "" {
		out.DNSServer, out.DNSProtocol, out.DNSTLSName, out.DNSDoHPath = config.DNSAnnounced, "", "", ""
	}
	if l.BlockIPv6 {
		out.IPv6 = config.LeakIPv6Block
	}
	return out
}

// edit is the change of the router's policy that makes a policy of this
// device from now to want, both as they are here.
func (f *followed) edit(now, want config.Policy) (follow.Edit, error) {
	i := slices.IndexFunc(f.Policies.Policies, func(p follow.Policy) bool { return now.From != nil && p.ID == now.From.ID })
	if i < 0 {
		return follow.Edit{}, errors.New("the router does not have this policy any more")
	}
	e := follow.Edit{Base: f.Policies.Policies[i]}
	e.New = e.Base
	n := &e.New
	change := func(is bool, do func()) {
		if is {
			do()
		}
	}
	change(want.Name != now.Name, func() { n.Name = strings.TrimSpace(want.Name) })
	change(want.Country != now.Country, func() { n.Country = want.Country })
	change(want.DropMode != now.DropMode, func() { n.DropMode = cmp.Or(want.DropMode, config.DropReject) })
	change(want.Selection != now.Selection, func() { n.Selection = cmp.Or(want.Selection, config.SelectPriority) })
	change(config.On(want.KillSwitch) != config.On(now.KillSwitch), func() { n.KillSwitch = config.On(want.KillSwitch) })
	domains, cidrs := want.Domains, want.CIDRs
	if e.Base.Whole && hasRules(e.Base) {
		domains, cidrs = without(domains, wholeDomains), without(cidrs, wholeCIDRs)
	}
	change(!slices.Equal(want.Domains, now.Domains), func() { n.Domains = domains })
	change(!slices.Equal(want.CIDRs, now.CIDRs), func() { n.CIDRs = cidrs })
	change(!slices.Equal(want.ASNs, now.ASNs), func() { n.ASNs = want.ASNs })
	if !slices.Equal(want.Lists, now.Lists) {
		n.Lists = nil
		for _, here := range want.Lists {
			theirs := ""
			for k, v := range f.Lists {
				if v == here {
					theirs = k
				}
			}
			if theirs == "" {
				return e, fmt.Errorf("the rule list %q is not on the router: use one of the router's lists", here)
			}
			n.Lists = append(n.Lists, theirs)
		}
	}
	a, b, l := now.Leak, want.Leak, &n.Leak
	change(config.On(a.BlockDoT) != config.On(b.BlockDoT), func() { l.BlockDoT = config.On(b.BlockDoT) })
	change(config.On(a.BlockDoH) != config.On(b.BlockDoH), func() { l.BlockDoH = config.On(b.BlockDoH) })
	change(config.On(a.BlockQUIC) != config.On(b.BlockQUIC), func() { l.BlockQUIC = config.On(b.BlockQUIC) })
	change(config.On(a.WebRTC) != config.On(b.WebRTC), func() { l.WebRTC = config.On(b.WebRTC) })
	change(a.IPv6 != b.IPv6, func() { l.BlockIPv6 = b.IPv6 == config.LeakIPv6Block })
	change(a.DNSServer != b.DNSServer || a.DNSProtocol != b.DNSProtocol || a.DNSTLSName != b.DNSTLSName || a.DNSDoHPath != b.DNSDoHPath, func() {
		l.DNSServer, l.DNSProtocol, l.DNSTLSName, l.DNSDoHPath = b.Server(), b.DNSProtocol, b.DNSTLSName, b.DNSDoHPath
		if l.DNSServer == "" {
			l.DNSProtocol, l.DNSTLSName, l.DNSDoHPath = "", "", ""
		}
	})
	// The rest is not the router's to change from here.
	if want.AllTraffic != now.AllTraffic || !slices.Equal(want.Apps, now.Apps) || !slices.Equal(want.ExcludeApps, now.ExcludeApps) ||
		!slices.Equal(want.Tunnels, now.Tunnels) || want.Action != now.Action || !reflect.DeepEqual(want.Leak.DoHCanary, now.Leak.DoHCanary) {
		return e, errors.New("only the name, rules and protection of a router's policy can be changed from here")
	}
	return e, nil
}

// without is list without the last of each of these, which this device added.
func without(list, these []string) []string {
	list = slices.Clone(list)
	for _, s := range slices.Backward(these) {
		for i := len(list) - 1; i >= 0; i-- {
			if list[i] == s {
				list = slices.Delete(list, i, i+1)
				break
			}
		}
	}
	return list
}

// notes say what of a policy is not here as it is on the router.
func (f *followed) notes(cfg *config.Config, saved config.Router, rp follow.Policy) []string {
	out := []string{}
	var lacks []string
	p := f.policy(cfg, saved, rp)
	for _, t := range rp.Tunnels {
		if id := f.tunnel(cfg, saved, t); id == followVia || id == followBlock {
			lacks = append(lacks, cmp.Or(t.Name, t.ID))
		}
	}
	switch {
	case p.Action == config.ActionVia:
		out = append(out, "None of its tunnels is on this device: away from the router, its connections go through the router.")
	case p.Action == config.ActionBlock:
		out = append(out, "None of its tunnels is on this device: away from the router, its connections are blocked.")
	case len(lacks) > 0:
		out = append(out, fmt.Sprintf("Not on this device: %s. While its other tunnels are down, its connections are blocked.", strings.Join(lacks, ", ")))
	}
	if rp.Content {
		out = append(out, "Its rules for the contents of pages work on the router only.")
	}
	if rp.IgnoreCNAME {
		out = append(out, "The router goes by the name asked only. Here a site's other names count too.")
	}
	if rp.Selection != "" && rp.Selection != config.SelectPriority && rp.Selection != config.SelectLatency {
		out = append(out, "The router chooses the tunnel by speed. Here it is the one that answers fastest.")
	}
	return out
}
