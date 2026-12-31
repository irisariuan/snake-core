package policysync

import (
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/match"
)

// takenIDs are numbers and ids that a round must not give to something new.
type takenIDs struct {
	policy, profile int
	exits           set
}

// names is what things are called in the settings, where that is something else
// than in the document: folders by name, and policies (uids) that are copies.
type names struct{ folders, policies map[string]string }

// apply is a document as this device's settings: its tunnels in place of the
// document's, with those that only this device has, and what it lacks said in
// Missing.
type apply struct {
	doc    *Doc
	config *config.Config
	links  map[string]string
	own    *own
	taken  takenIDs
	names  names
	// accepts: MITM rules that would wait for the person are used.
	accepts bool
}

func (a apply) do() (*config.Config, error) {
	c := clone(a.config)
	roomForFolders(c, setOf(keys(a.doc.Folders, "name")))
	roomForLists(c, setOf(keys(a.doc.Lists, "name")))
	// was is as before, with these names.
	was := *a.config
	was.RuleLists = c.RuleLists
	brought := routersOf(c)
	if err := a.doc.DNS.putDNS(c); err != nil {
		return nil, err
	}
	made, ids, err := a.exits(c)
	if err != nil {
		return nil, err
	}
	// What the document says of a policy's exit, here. One that it does not
	// explain lets nothing out.
	exit := func(ref string) string { return cmp.Or(ids[ref], blockID) }

	// Folders and lists: what a router brought stays.
	var all []config.Folder
	had := set{}
	for _, f := range a.doc.Folders {
		n, err := into[config.Folder](f)
		if err != nil {
			return nil, err
		}
		// What exits replace is this device's: older programs read it.
		old := n.Name
		if was, ok := a.names.folders[old]; ok {
			old = was
		}
		if i := slices.IndexFunc(c.Folders, func(f config.Folder) bool { return f.Name == old && f.From == nil }); i >= 0 {
			n.Settings = c.Folders[i].Settings
		}
		all = append(all, n)
		had[n.Name] = true
	}
	for _, f := range c.Folders {
		if !had[f.Name] && brought.folders[f.Name] {
			all = append(all, f)
		}
	}
	var ruleLists []config.RuleList
	for _, f := range a.doc.Lists {
		l, err := into[config.RuleList](f)
		if err != nil {
			return nil, err
		}
		if !brought.lists[l.Name] {
			ruleLists = append(ruleLists, l)
		}
	}
	for _, l := range c.RuleLists {
		if brought.lists[l.Name] {
			ruleLists = append(ruleLists, l)
		}
	}
	c.RuleLists = ruleLists
	open, err := a.mitmLists(c, &was, brought)
	if err != nil {
		return nil, err
	}
	var scripts []config.Extension
	for _, f := range a.doc.Extensions {
		// Only a router's has a from, and none of those is shared.
		x, err := into[config.Extension](f.without("from"))
		if err != nil {
			return nil, err
		}
		scripts = append(scripts, x)
	}
	c.Extensions = scripts

	if err := a.policies(c, brought, exit, open); err != nil {
		return nil, err
	}
	if err := a.extensions(c); err != nil {
		return nil, err
	}
	c.Folders = all
	groupFolders(c)
	return c, a.profiles(c, brought, made, exit)
}

// mitmLists puts in the document's. It returns those with other lines now while
// a version waited here, or with the version that was turned down here: their
// policies ask.
func (a apply) mitmLists(c, was *config.Config, brought fromRouters) (open set, err error) {
	open = set{}
	moved := movedLists(was.MITMLists, a.doc)
	before := map[string]string{}
	for old, n := range moved {
		before[n] = old
	}
	c.MITMLists = nil
	for _, f := range a.doc.MITMLists {
		l, err := into[config.MITMList](f.without("waiting", "skipped"))
		if err != nil {
			return nil, err
		}
		// Another device may have said yes to what waits here.
		if i := mitmList(was.MITMLists, cmp.Or(before[l.Name], l.Name)); i >= 0 {
			w := was.MITMLists[i]
			if undecided(l, w) {
				open[l.Name] = true
			}
			if w.Source == l.Source {
				l.Skipped = w.Skipped
				if w.Waiting != nil {
					l.Offer(w.Waiting.Lines)
				}
			}
		}
		c.MITMLists = append(c.MITMLists, l)
	}
	// A followed policy is on this device alone, but its MITM tab can use the
	// lists: the document says nothing about it.
	for i := range c.Policies {
		p := &c.Policies[i]
		if !brought.policies[p.ID] || len(p.MITMLists) == 0 {
			continue
		}
		old := *p
		p.MITMLists = slices.Clone(p.MITMLists)
		for k, name := range old.MITMLists {
			if n := moved[name]; n != "" {
				p.MITMLists[k] = n
			} else if gone := mitmList(was.MITMLists, name); mitmList(c.MITMLists, name) < 0 && gone >= 0 {
				// Deleted elsewhere, but in use here: it stays, for this device.
				l := was.MITMLists[gone]
				l.OnlyHere = true
				c.MITMLists = append(c.MITMLists, l)
			}
		}
		if opensMore(c, *p, was, old) {
			p.MITMHeld = true
		}
		if a.accepts && !old.MITMHeld && !intersects(p.MITMLists, open) {
			useMITM(p)
		}
		if p.MITMHeld {
			*p = goingOn(c, *p, was, &old)
		}
	}
	return open, nil
}

// movedLists are the MITM rule lists of this device that have another name in
// the document: their name is gone, and one that is new here has their address,
// or the same lines.
func movedLists(all []config.MITMList, d *Doc) map[string]string {
	there, out := setOf(keys(d.MITMLists, "name")), map[string]string{}
	var fresh []Fields
	for _, f := range d.MITMLists {
		if mitmList(all, f.text("name")) < 0 {
			fresh = append(fresh, f)
		}
	}
	for _, l := range all {
		if there[l.Name] {
			continue
		}
		i := slices.IndexFunc(fresh, func(f Fields) bool {
			if l.Source != "" {
				return f.text("source") == l.Source
			}
			return !f.has("source") && len(l.Lines) > 0 && slices.Equal(f.texts("lines"), l.Lines)
		})
		if i >= 0 {
			out[l.Name] = fresh[i].text("name")
			fresh = slices.Delete(fresh, i, i+1)
		}
	}
	return out
}

// policies puts in the document's. They keep their number here, and the places
// among those of a router.
func (a apply) policies(c *config.Config, brought fromRouters, exit func(string) string, open set) error {
	was, before := a.config, map[string]*config.Policy{}
	next := a.taken.policy + 1
	for i := range c.Policies {
		p := c.Policies[i]
		if p.UID != "" && before[p.UID] == nil {
			before[p.UID] = &p
		}
		next = max(next, p.ID+1)
	}
	// The copies of policies that waited, made of a clash, wait too.
	waited := set{}
	for _, p := range was.Policies {
		if p.MITMHeld && p.UID != "" { // a router's have none
			waited[p.UID] = true
		}
	}
	var all []config.Policy
	for _, f := range a.doc.Policies {
		uid := f.text("uid")
		p, err := into[config.Policy](f.without(slices.Concat(older, []string{"exit", "exits", "id", "from", "mitm_held", "mitm_agreed"})...))
		if err != nil {
			return err
		}
		old := before[uid]
		if p.Exit = exit(f.text("exit")); old != nil {
			p.ID = old.ID
			keepOlder(&p, old)
		} else {
			p.ID = next
			next++
		}
		// What it opens here now changes only when the person says so.
		if needsYes(c, p, was, old) {
			p.MITMHeld = true
		}
		// The person said yes to all that comes in. What waited before that goes
		// on waiting.
		if a.accepts && !waited[uid] && !waited[a.names.policies[uid]] && !intersects(p.MITMLists, open) {
			useMITM(&p)
		}
		// What was agreed to before is used until then.
		if p.MITMHeld {
			p = goingOn(c, p, was, old)
		}
		all = append(all, p)
	}
	var out []config.Policy
	for _, p := range c.Policies {
		if brought.policies[p.ID] {
			out = append(out, p)
		} else if len(all) > 0 {
			out = append(out, all[0])
			all = all[1:]
		}
	}
	c.Policies = append(out, all...)
	return nil
}

// keepOlder keeps the settings of a policy that its exit replaces: the core
// writes them by the exit, for older programs.
func keepOlder(p, old *config.Policy) {
	p.Action, p.Tunnels, p.KillSwitch, p.RouterPolicy, p.GroupPolicies = old.Action, old.Tunnels, old.KillSwitch, old.RouterPolicy, old.GroupPolicies
	p.Leak, p.Via, p.ViaFallback, p.AtRouters, p.OtherRouters = old.Leak, old.Via, old.ViaFallback, old.AtRouters, old.OtherRouters
	p.Country, p.Selection, p.Missing = old.Country, old.Selection, old.Missing
}

// extensions puts in those of a router. One stays under a new name where the
// person has one of its name now, also in the router's rules. The core finds it
// by its mark.
func (a apply) extensions(c *config.Config) error {
	own := set{}
	for _, x := range c.Extensions {
		own[match.ExtensionKey(x.Name)] = true
	}
	var clash []config.Extension
	for _, x := range a.config.Extensions {
		if x.From == nil {
			continue
		}
		if own[match.ExtensionKey(x.Name)] {
			clash = append(clash, x)
		} else {
			c.Extensions = append(c.Extensions, x)
		}
	}
	for _, x := range clash {
		old := asks(x.Name)
		x.Name = freeExtension(c, cmp.Or(x.From.Name, x.Name))
		for i := range c.Policies {
			p := &c.Policies[i]
			if p.From == nil || p.From.Router != x.From.Router {
				continue
			}
			if config.IsHiss(p.Domains) {
				if old.any(p.Domains, nil) { // a name in its MITM tab is this device's own
					return fmt.Errorf("the policy %q asks the router's extension %q, and one of this device has the same name: give that one another name", p.Name, x.From.Name)
				}
				continue
			}
			lines := slices.Clone(p.Domains)
			for k := range lines {
				lines[k] = old.renamed(lines[k], x.Name)
			}
			p.Domains = lines
		}
		c.Extensions = append(c.Extensions, x)
	}
	return checkSize(c)
}

func checkSize(c *config.Config) error {
	size := 0
	for _, x := range c.Extensions {
		size += len(x.Code)
	}
	return extensionsFit(len(c.Extensions), size)
}

func extensionsFit(count, size int) error {
	if count > config.MaxExtensions || size > config.MaxCodes {
		return ErrExtensionsTooLarge
	}
	return nil
}

// freeExtension is a name that no extension has and no policy uses.
func freeExtension(c *config.Config, name string) string {
	out := name
	for n := 2; ; n++ {
		a := asks(out)
		if !slices.ContainsFunc(c.Extensions, func(x config.Extension) bool { return match.ExtensionKey(x.Name) == match.ExtensionKey(out) }) &&
			!slices.ContainsFunc(c.Policies, a.uses) {
			return out
		}
		end := fmt.Sprintf("-%d", n)
		out = shorter(name, 64-len(end)) + end
	}
}

// profiles puts in the document's and the exits, with the switches of a
// router's policies as they are.
func (a apply) profiles(c *config.Config, brought fromRouters, made []config.Exit, exit func(string) string) error {
	numbers := map[string]int{}
	for _, p := range c.Policies {
		if _, ok := numbers[p.UID]; !ok && p.UID != "" {
			numbers[p.UID] = p.ID
		}
	}
	saved := set{}
	for _, r := range c.Routers {
		saved[r.Key] = true
	}
	had, next := c.Profiles, a.taken.profile
	for _, p := range had {
		next = max(next, p.ID)
	}
	there := byKey(a.doc.Policies, "uid")
	var out []config.Profile
	links := set{}
	for _, f := range a.doc.Profiles {
		uid := f.text("uid")
		p, err := into[config.Profile](f.without("id", "policies", "exits", "beside", "routers", "from"))
		if err != nil {
			return err
		}
		p.Policies = nil
		for _, u := range f.texts("policies") {
			if id, ok := numbers[u]; ok {
				p.Policies = append(p.Policies, id)
			}
		}
		if i := slices.IndexFunc(had, func(p config.Profile) bool { return p.UID == uid }); i >= 0 {
			p.ID, p.Beside = had[i].ID, had[i].Beside
			for _, id := range had[i].Policies {
				if brought.policies[id] {
					p.Policies = append(p.Policies, id)
				}
			}
		} else {
			next++
			p.ID = next
		}
		if p.Routers = filter(f.texts("routers"), func(r string) bool { return saved[r] }); len(p.Routers) == 0 {
			p.Routers = nil
		}
		for _, r := range p.Routers {
			links[r] = true
		}
		for _, q := range c.Policies {
			if brought.policies[q.ID] {
				continue
			}
			if in := there[q.UID].fields("exits"); in.has(uid) {
				if id := exit(in.text(uid)); id != q.Exit {
					setExit(&p, q.ID, id)
				}
			}
		}
		out = append(out, p)
	}
	c.Exits, c.UseExits = made, true
	alive := set{directID: true, blockID: true}
	for _, e := range made {
		alive[e.ID] = true
	}
	own, called := out, set{}
	for _, p := range own {
		called[nameKey(p.Name)] = true
	}
	for _, p := range had {
		if !brought.profiles[p.ID] {
			continue
		}
		p.Routers = filter(p.Routers, func(r string) bool { return !links[r] })
		// It gives way to one of this name that came from another device: the
		// core refuses two.
		p.Name = freeName(p.Name, called, nameKey)
		// A router's profile is this device's, but its exits are shared.
		p.Exits = maps.Clone(p.Exits)
		for id, e := range p.Exits {
			if !alive[e] {
				p.Exits[id] = blockID
			}
		}
		out = append(out, p)
	}
	// Each device has its own default. A new one starts with the document's.
	if a.own.fresh && a.config.DefaultProfile == 0 && !slices.ContainsFunc(had, func(p config.Profile) bool { return !brought.profiles[p.ID] }) {
		if i := slices.IndexFunc(own, func(p config.Profile) bool { return p.UID == a.doc.DefaultProfile }); i >= 0 {
			c.DefaultProfile = own[i].ID
		}
	}
	c.Profiles = out
	if _, ok := c.Profile(c.DefaultProfile); !ok {
		c.DefaultProfile = 0
	}
	if _, ok := c.Profile(c.ProfilePick); !ok {
		c.ProfilePick = 0
	}
	return nil
}

// exits are those of the document, and this device's ids for them.
func (a apply) exits(c *config.Config) ([]config.Exit, map[string]string, error) {
	had := map[string]*config.Exit{}
	ids, taken := map[string]string{directID: directID, blockID: blockID}, maps.Clone(a.taken.exits)
	if taken == nil {
		taken = set{}
	}
	uids := map[string]string{}
	for i := range c.Exits {
		e := &c.Exits[i]
		if e.UID != "" && had[e.UID] == nil {
			had[e.UID] = e
		}
		taken[e.ID] = true
		uids[e.ID] = e.UID
	}
	used := set{}
	for _, p := range a.doc.Policies {
		for _, e := range p.exitsNamed() {
			used[e] = true
		}
	}
	// A router's profile is only here, and so is which exits it uses.
	for _, p := range c.Profiles {
		if p.From != nil {
			for _, e := range p.Exits {
				used[uids[e]] = true
			}
		}
	}
	called := set{}
	for _, n := range keys(a.doc.Exits, "name") {
		called[nameKey(n)] = true
	}
	next := 1
	var out []config.Exit
	for _, f := range a.doc.Exits {
		uid := f.text("uid")
		old := had[uid]
		e, err := into[config.Exit](f.without("id", "tunnels", "missing"))
		if err != nil {
			return nil, nil, err
		}
		a.lead(&e, f, c, old)
		for taken[fmt.Sprintf("e%d", next)] {
			next++
		}
		if old != nil {
			e.ID = old.ID
		} else {
			e.ID = fmt.Sprintf("e%d", next)
		}
		taken[e.ID] = true
		ids[uid] = e.ID
		if !f.has("name") {
			// Every device has its own name for it.
			name := "Exit"
			if old != nil {
				name = old.Name
			}
			e.Name = name
			for n := 2; !called.insert(nameKey(e.Name)); n++ {
				e.Name = fmt.Sprintf("%s %d", name, n)
			}
		}
		// One without a way here would send its traffic out directly.
		kind := kindOf(e)
		isTunnels := kind == config.ExitTunnels
		if len(e.Missing) == 0 && (isTunnels || kind == config.ExitRouter && !blocksOtherwise(e)) {
			way := wayOf(c, e)
			open := slices.ContainsFunc(c.Tunnels, func(t config.Tunnel) bool { return t.Enabled && slices.Contains(way, t.ID) })
			waited := old != nil && slices.ContainsFunc(old.Missing, func(m config.Missing) bool { return m.Kind == config.MissingChoice })
			same := old != nil && kindOf(*old) == kind && old.Router == e.Router &&
				len(old.Tunnels) == 0 && old.KillSwitch == e.KillSwitch && len(old.Missing) == 0
			if len(way) == 0 && (isTunnels && used[uid] || !isTunnels && !same) || waited && !open {
				e.Missing = []config.Missing{{Kind: config.MissingChoice}}
			}
		}
		out = append(out, e)
	}
	return out, ids, nil
}

// lead gives the exit this device's tunnels, and says what it lacks.
func (a apply) lead(e *config.Exit, f Fields, c *config.Config, old *config.Exit) {
	mine := tunnelIDs(c)
	for _, ref := range f.texts("tunnels") {
		if id := a.links[ref]; mine[id] {
			if !slices.Contains(e.Tunnels, id) {
				e.Tunnels = append(e.Tunnels, id)
			}
		} else {
			t := a.doc.Tunnels[ref]
			e.Missing = append(e.Missing, config.Missing{Kind: config.MissingTunnel, ID: ref, Name: cmp.Or(t.Name, ref), Type: t.Type})
		}
	}
	var now []string
	if old != nil {
		now = old.Tunnels
	}
	e.Tunnels = joinedTunnels(e.Tunnels, now, func(t string) bool { return mine[t] && a.own.has(t, e.UID) })
	// Others use their own there. Without any here it is blocked, unless this
	// device had none on purpose. Where each chooses for itself, it waits on,
	// whatever the others do.
	used := len(f.texts(ownTunnels)) > 0
	waits := old != nil && slices.ContainsFunc(old.Missing, func(m config.Missing) bool { return m.Kind == config.MissingTunnel })
	if len(e.Tunnels)+len(e.Missing) == 0 && (used && (old == nil || len(now) > 0) || waits && (used || a.own.alone[e.UID])) {
		e.Missing = append(e.Missing, elsewhere)
	}
	if _, ok := c.SavedRouter(e.Router); e.Router != "" && !ok {
		e.Missing = append(e.Missing, config.Missing{Kind: config.MissingRouter, ID: e.Router, Name: cmp.Or(a.doc.Routers[e.Router], fingerprint(e.Router))})
	}
}

// fingerprint is a router's key in a form that people can compare.
func fingerprint(key string) string {
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) < 8 {
		return key
	}
	h := hex.EncodeToString(b[:8])
	return h[:4] + " " + h[4:8] + " " + h[8:12] + " " + h[12:]
}

// kindOf: one with a word that this version does not know needs a tunnel.
func kindOf(e config.Exit) string {
	switch e.Kind {
	case config.ExitRouter, config.ExitDirect, config.ExitBlock:
		return e.Kind
	}
	return config.ExitTunnels
}

func blocksOtherwise(e config.Exit) bool {
	return e.KillSwitch || e.Kind == config.ExitRouter && e.Fallback == config.FallbackBlock
}

// wayOf are the tunnels by which an exit can go.
func wayOf(c *config.Config, e config.Exit) []string {
	switch kindOf(e) {
	case config.ExitTunnels:
		return e.Tunnels
	case config.ExitRouter:
		var out []string
		if r, ok := c.SavedRouter(e.Router); ok && r.Tunnel != "" {
			out = append(out, r.Tunnel)
		}
		if e.Fallback != config.FallbackBlock {
			out = append(out, e.Tunnels...)
		}
		return out
	}
	return nil
}
