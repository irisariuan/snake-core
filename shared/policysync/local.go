package policysync

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
)

// older are a policy's settings that its exit replaces.
var older = []string{
	"action", "tunnels", "kill_switch", "router_policy", "router_policies", "leak", "via", "via_fallback",
	"at_routers", "other_routers", "expected_country", "selection", "missing",
}

// olderOfFolder are those of a folder.
var olderOfFolder = []string{"tunnels", "kill_switch", "leak", "missing", ownTunnels}

// fromRouters is what of a device's settings a followed router brought: it is
// not shared, and a round leaves it alone.
type fromRouters struct {
	policies, profiles map[int]bool
	// folders are those of routers' policies.
	lists, folders set
}

func routersOf(c *config.Config) fromRouters {
	b := fromRouters{map[int]bool{}, map[int]bool{}, set{}, set{}}
	with, own := set{}, set{}
	for _, p := range c.Policies {
		to := own
		if p.From != nil {
			b.policies[p.ID] = true
			to = with
		}
		for _, f := range chain(c, p.Folder) {
			to[f.Name] = true
		}
	}
	for _, p := range c.Profiles {
		if p.From != nil {
			b.profiles[p.ID] = true
		}
	}
	for _, l := range c.RuleLists {
		if l.From != nil {
			b.lists[l.Name] = true
		}
	}
	for f := range with {
		if !own[f] {
			b.folders[f] = true
		}
	}
	for _, f := range c.Folders {
		if f.From != nil {
			b.folders[f.Name] = true
		}
	}
	return b
}

// chain is the folder with this name and those it is in, innermost first.
func chain(c *config.Config, name string) []config.Folder {
	var out []config.Folder
	for name != "" && !slices.ContainsFunc(out, func(f config.Folder) bool { return f.Name == name }) {
		i := slices.IndexFunc(c.Folders, func(f config.Folder) bool { return f.Name == name })
		if i < 0 {
			break
		}
		out = append(out, c.Folders[i])
		name = c.Folders[i].Parent
	}
	return out
}

func isIn(c *config.Config, folder, other string) bool {
	return slices.ContainsFunc(chain(c, folder), func(f config.Folder) bool { return f.Name == other })
}

// clone is a copy whose lists can be changed. What is in a policy or another
// thing is shared: put a new one in, never change one.
func clone(c *config.Config) *config.Config {
	out := *c
	out.Tunnels, out.Policies, out.RuleLists = slices.Clone(c.Tunnels), slices.Clone(c.Policies), slices.Clone(c.RuleLists)
	out.MITMLists, out.Routers, out.Extensions = slices.Clone(c.MITMLists), slices.Clone(c.Routers), slices.Clone(c.Extensions)
	out.Exits, out.Folders, out.Profiles = slices.Clone(c.Exits), slices.Clone(c.Folders), slices.Clone(c.Profiles)
	return &out
}

// setExit says which exit a policy has in the profile; "": its own.
func setExit(p *config.Profile, policy int, exit string) {
	if exit == "" && p.Exits[policy] == "" {
		return
	}
	in := make(map[int]string, len(p.Exits)+1)
	for k, v := range p.Exits {
		in[k] = v
	}
	if in[policy] = exit; exit == "" {
		delete(in, policy)
	}
	if len(in) == 0 {
		in = nil
	}
	p.Exits = in
}

// exitRef is what the document calls an exit (its id here); "": none.
func exitRef(c *config.Config, id string) string {
	if id == directID || id == blockID {
		return id
	}
	for _, e := range c.Exits {
		if e.ID == id && id != "" {
			return e.UID
		}
	}
	return ""
}

// exitFields is an exit as the document has it: without this device's id for
// it, and without what says nothing.
func exitFields(e config.Exit) Fields {
	f := fieldsFrom(e).without("id")
	if f["kill_switch"] == false {
		delete(f, "kill_switch")
	}
	for k, usual := range map[string]string{"kind": config.ExitTunnels, "fallback": config.FallbackTunnels, "selection": config.SelectPriority} {
		if f.text(k) == usual {
			delete(f, k)
		}
	}
	return f
}

// localOf is the part of a device's settings that is shared, with tunnels still
// by this device's ids. Policies, profiles and exits need their uids.
func localOf(c *config.Config, brought fromRouters) *Doc {
	d := &Doc{Format: Format, DNS: dnsOf(c), Routers: map[string]string{}}
	uids := map[int]string{}
	for _, p := range c.Policies {
		if brought.policies[p.ID] {
			continue
		}
		if p.UID != "" && uids[p.ID] == "" {
			uids[p.ID] = p.UID
		}
		f := fieldsFrom(p).without(slices.Concat(older, []string{"id", "mitm_held", "mitm_agreed", "exit", "exits", ownTunnels, apart})...)
		if own := exitRef(c, p.Exit); own != "" {
			f["exit"] = own
			other := Fields{}
			for _, prof := range c.Profiles {
				if ref := exitRef(c, prof.Exits[p.ID]); ref != "" && prof.UID != "" && !brought.profiles[prof.ID] {
					other[prof.UID] = ref
				}
			}
			f.put("exits", other)
		}
		d.Policies = append(d.Policies, f)
	}
	for _, f := range c.Folders {
		if !brought.folders[f.Name] {
			d.Folders = append(d.Folders, fieldsFrom(f).without(olderOfFolder...))
		}
	}
	for _, e := range c.Exits {
		if e.UID != "" {
			d.Exits = append(d.Exits, exitFields(e))
		}
	}
	for _, l := range c.RuleLists {
		if !brought.lists[l.Name] {
			d.Lists = append(d.Lists, fieldsFrom(l))
		}
	}
	for _, l := range c.MITMLists {
		// One that stays for a router's policy (apply.mitmLists) is not shared.
		// What waits for a yes, or got a no, is about this device alone.
		if !l.OnlyHere {
			d.MITMLists = append(d.MITMLists, fieldsFrom(l).without("waiting", "skipped"))
		}
	}
	for _, x := range c.Extensions {
		if x.From == nil {
			d.Extensions = append(d.Extensions, fieldsFrom(x))
		}
	}
	for _, r := range c.Routers {
		d.Routers[r.Key] = ""
	}
	for _, p := range c.Profiles {
		if brought.profiles[p.ID] {
			continue
		}
		// Its exits are with the policies.
		f := fieldsFrom(p).without("id", "exits", "beside", "policies")
		var on []string
		for _, id := range p.Policies {
			if u := uids[id]; u != "" {
				on = append(on, u)
			}
		}
		f.put("policies", list(on))
		d.Profiles = append(d.Profiles, f)
		if p.ID == c.DefaultProfile {
			d.DefaultProfile = p.UID
		}
	}
	return d
}

// waits: the exit waits for a tunnel in the place of another device's own.
func (f Fields) waits() bool {
	return slices.ContainsFunc(f.missing(), func(m Fields) bool { return m.text("kind") == config.MissingTunnel && m.text("type") == elsewhere.Type })
}

func (f Fields) missing() []Fields {
	all, _ := f["missing"].([]any)
	var out []Fields
	for _, m := range all {
		if m, ok := m.(Fields); ok {
			out = append(out, m)
		}
	}
	return out
}

// missingTunnels are the document's tunnels that this device lacks.
func (f Fields) missingTunnels() []string {
	var out []string
	for _, m := range f.missing() {
		if m.text("kind") == config.MissingTunnel && m.text("type") != elsewhere.Type && m.has("id") {
			out = append(out, m.text("id"))
		}
	}
	return out
}

// elsewhere: another device uses its own tunnel here, and this one has none.
var elsewhere = config.Missing{Kind: config.MissingTunnel, ID: "own", Name: "a tunnel of another device", Type: "own"}

// roomForFolders makes room for folders of these names from other devices: a
// router's folder, which is only on this one, gets another name.
func roomForFolders(c *config.Config, names set) {
	for i := range c.Folders {
		f := &c.Folders[i]
		if f.From == nil || !names[f.Name] {
			continue
		}
		old, n := f.Name, 2
		name := func() string { return fmt.Sprintf("%s %d", old, n) }
		for names[name()] || slices.ContainsFunc(c.Folders, func(f config.Folder) bool { return f.Name == name() }) {
			n++
		}
		f.Name = name()
		for j := range c.Policies {
			if p := &c.Policies[j]; p.Folder == old && p.From != nil {
				p.Folder = f.Name
			}
		}
	}
}

// roomForLists does the same for a router's rule lists, or the policies from
// other devices would use the router's list instead of their own.
func roomForLists(c *config.Config, names set) {
	taken := maps.Clone(names)
	for _, l := range c.RuleLists {
		taken[l.Name] = true
	}
	for i := range c.RuleLists {
		l := &c.RuleLists[i]
		if l.From == nil || !names[l.Name] {
			continue
		}
		old := l.Name
		l.Name = freeName(old, taken, func(s string) string { return s })
		for j := range c.Policies {
			p := &c.Policies[j]
			if p.From == nil || p.From.Router != l.From.Router {
				continue
			}
			p.Lists = slices.Clone(p.Lists)
			for k, n := range p.Lists {
				if n == old {
					p.Lists[k] = l.Name
				}
			}
		}
	}
}

// fillUIDs gives every policy, profile and exit that has none its uid. The
// second of two with the same one is a copy, so a new one.
func fillUIDs(c *config.Config, newID func() string) {
	fill := func(n int, at func(int) (*string, bool)) {
		seen := set{}
		for i := range n {
			if u, own := at(i); own && (*u == "" || !seen.insert(*u)) {
				*u = newID()
			}
		}
	}
	fill(len(c.Policies), func(i int) (*string, bool) { return &c.Policies[i].UID, c.Policies[i].From == nil })
	fill(len(c.Profiles), func(i int) (*string, bool) { return &c.Profiles[i].UID, c.Profiles[i].From == nil })
	fill(len(c.Exits), func(i int) (*string, bool) { return &c.Exits[i].UID, true })
}

// forgetting is the state as the app leaves the settings when these routers are
// forgotten: that is about this device, and no word about the policies.
func (d *Doc) forgetting(routers []string) *Doc {
	if len(routers) == 0 {
		return d
	}
	out := d.clone()
	for _, key := range routers {
		delete(out.Routers, key)
		for i := 0; i < len(out.Exits); i++ {
			e := out.Exits[i]
			if e.text("kind") != config.ExitRouter || e.text("router") != key {
				continue
			}
			otherwise := e["kill_switch"] == true || e.text("fallback") == config.FallbackBlock
			missing := e.missing()
			strict := otherwise || len(missing) > 0
			lacks := slices.ContainsFunc(missing, func(m Fields) bool { return m.text("kind") == config.MissingTunnel })
			used := slices.ContainsFunc(out.Policies, func(p Fields) bool { return slices.Contains(p.exitsNamed(), e.text("uid")) })
			if len(e.texts("tunnels")) == 0 && !lacks || !used {
				instead := directID
				if strict {
					instead = blockID
				}
				out.replaceExit(e.text("uid"), instead)
				out.Exits = slices.Delete(out.Exits, i, i+1)
				i--
				continue
			}
			e = e.without("kind", "router", "router_policy", "router_tunnel", "fallback", "missing", "kill_switch")
			var left []any
			for _, m := range missing {
				if m.text("kind") != config.MissingRouter {
					left = append(left, m)
				}
			}
			if left != nil {
				e["missing"] = left
			}
			// What is still missing blocks already, only here.
			if otherwise || strict && left == nil {
				e["kill_switch"] = true
			}
			out.Exits[i] = e
		}
		for _, p := range out.Profiles {
			p.put("routers", list(filter(p.texts("routers"), func(r string) bool { return r != key })))
		}
	}
	return out
}

// replaceExit has the policies go another way than by an exit that goes.
func (d *Doc) replaceExit(old, by string) {
	for _, p := range d.Policies {
		if p.has("exit") && p.text("exit") == old {
			p["exit"] = by
		}
		in := p.fields("exits")
		if in == nil {
			continue
		}
		now := Fields{}
		for prof, e := range in {
			if e == old {
				e = by
			}
			if e != p["exit"] {
				now[prof] = e
			}
		}
		p.put("exits", now)
	}
}

// isNamed: the name of an exit is made of one of these tunnels' names, by the
// core (all of them, with commas) or an app, with a number when it was taken.
// only: of these alone.
func isNamed(name string, after []string, only bool) bool {
	// A tunnel's own name can have commas: the longest ones first.
	names := set{}
	for _, t := range after {
		if k := nameKey(t); k != "" {
			names[", "+k+", "] = true
		}
	}
	all := sorted(names)
	slices.SortStableFunc(all, func(a, b string) int { return len([]rune(b)) - len([]rune(a)) })
	test := func(name string) bool {
		left := ", " + nameKey(name) + ", "
		for _, k := range all {
			for strings.Contains(left, k) {
				if !only {
					return true
				}
				left = strings.Replace(left, k, ", ", 1)
			}
		}
		return only && left == ", "
	}
	if test(name) {
		return true
	}
	i := strings.LastIndexByte(name, ' ')
	if i < 0 || !isNumber(name[i+1:]) {
		return false
	}
	return test(name[:i])
}

func isNumber(s string) bool {
	return s != "" && len(s) < 19 && strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) < 0
}

var dnsFlags = []string{"doh_canary", "sniff_sni"}

// dnsOf are the encrypted DNS settings of the whole device, each a part of its
// own; nil: all as Snake has them by itself. Not where other lookups go: that
// names a tunnel.
func dnsOf(c *config.Config) Fields {
	f := Fields{}
	if c.BlockDoT != "" {
		f["block_dot"] = c.BlockDoT
	}
	if c.BlockDoH != "" {
		f["block_doh"] = c.BlockDoH
	}
	if c.DoHCanary != nil {
		f["doh_canary"] = *c.DoHCanary
	}
	if c.SniffSNI {
		f["sniff_sni"] = true
	}
	// An empty list is not the built-in one.
	for key, l := range dnsLists(&c.DNSLists) {
		if *l == nil {
			continue
		}
		all := make([]any, len(*l))
		for i, s := range *l {
			all[i] = s
		}
		f[key] = all
	}
	if len(f) == 0 {
		return nil
	}
	return f
}

func dnsLists(l *config.DNSLists) map[string]*[]string {
	return map[string]*[]string{"doh_domains": &l.DoHDomains, "doh_addresses": &l.DoHAddresses, "canary_domains": &l.CanaryDomains}
}

// putDNS puts these settings in the place of c's.
func (f Fields) putDNS(c *config.Config) error {
	for _, k := range []string{"block_dot", "block_doh"} {
		if f[k] != nil && !f.has(k) {
			return ErrUnreadable
		}
	}
	for _, k := range dnsFlags {
		if _, ok := f[k].(bool); f[k] != nil && !ok {
			return ErrUnreadable
		}
	}
	c.BlockDoT, c.BlockDoH = f.text("block_dot"), f.text("block_doh")
	c.DoHCanary = nil
	if on, ok := f["doh_canary"].(bool); ok {
		c.DoHCanary = &on
	}
	c.SniffSNI = f["sniff_sni"] == true
	c.DNSLists = config.DNSLists{}
	for key, l := range dnsLists(&c.DNSLists) {
		v, ok := f[key]
		if !ok {
			continue
		}
		all, ok := v.([]any)
		if !ok || slices.ContainsFunc(all, func(x any) bool { _, ok := x.(string); return !ok }) {
			return ErrUnreadable
		}
		*l = texts(v)
	}
	return nil
}
