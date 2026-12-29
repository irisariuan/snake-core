package policysync

import (
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
)

// A device can keep to itself which policies are on: their own switches, those
// of their folders, and which policies each profile runs. The document knows
// nothing of that: to it, such a device changed no switch.

// withSwitches is c with the switches as the document has them. What it does
// not know is off, and a profile that it does not know runs what runs there:
// the others hear nothing of this device's switches, which it keeps to itself.
// local is how base looked here.
func withSwitches(c *config.Config, theirs, base, local *Doc) *config.Config {
	out := clone(c)
	brought := routersOf(c)
	now := localOf(c, brought)
	there, was := theirs.clone(), base.clone()
	// Its fields there, or at the last round when it was deleted since.
	look := func(k kind) func(string) Fields {
		a, b := byKey(*there.list(k), k.key()), byKey(*was.list(k), k.key())
		return func(name string) Fields {
			if f := a[name]; f != nil {
				return f
			}
			return b[name]
		}
	}
	policy, folder, profile := look(policies), look(folders), look(profiles)
	for i := range out.Policies {
		if p := &out.Policies[i]; !brought.policies[p.ID] {
			p.Enabled = p.UID != "" && policy(p.UID)["enabled"] == true
		}
	}
	// What tells of a folder that got another name: not its switch, which can
	// be another one here.
	plain := func(d *Doc) *Doc {
		d = d.clone()
		for _, f := range d.Folders {
			delete(f, "off")
		}
		return d
	}
	old := map[string]string{}
	for was, n := range plain(now).renamed(folders, plain(local)) {
		old[n] = was
	}
	for i := range out.Folders {
		f := &out.Folders[i]
		if brought.folders[f.Name] {
			continue
		}
		have := folder(f.Name)
		if have == nil && old[f.Name] != "" {
			have = folder(old[f.Name])
		}
		f.Off = have["off"] == true
	}
	isThere, alive := setOf(keys(there.Policies, "uid")), set{}
	if theirs != nil {
		alive = theirs.running(theirs.DefaultProfile)
	} else if base != nil {
		alive = base.running(base.DefaultProfile)
	}
	wasIn := byKey(was.Profiles, "uid")
	for i := range out.Profiles {
		prof := &out.Profiles[i]
		if brought.profiles[prof.ID] {
			continue
		}
		have := profile(prof.UID)
		on := setOf(have.texts("policies"))
		before := on
		if f := wasIn[prof.UID]; f != nil {
			before = setOf(f.texts("policies"))
		}
		var runs []int
		for _, p := range out.Policies {
			is := false
			switch {
			case brought.policies[p.ID]:
				is = prof.Has(p.ID)
			case p.UID == "" || policy(p.UID) == nil:
			case have == nil:
				is = alive[p.UID]
			case isThere[p.UID]:
				is = on[p.UID]
			default:
				is = before[p.UID]
			}
			if is {
				runs = append(runs, p.ID)
			}
		}
		prof.Policies = runs
	}
	return out
}

// keepingSwitches is c, after a round, with the switches of mine, this device's
// settings before it, so that the policies it had run as they did. New ones
// are off, and a new profile runs what runs here without it, or at its router.
// wasFolder is what a folder was called before.
func keepingSwitches(c, mine *config.Config, wasFolder map[string]string) *config.Config {
	out := clone(c)
	had, alive := map[int]*config.Policy{}, map[int]bool{}
	for i := range mine.Policies {
		if p := &mine.Policies[i]; had[p.ID] == nil {
			had[p.ID] = p
		}
	}
	for i := range out.Policies {
		p := &out.Policies[i]
		alive[p.ID] = true
		p.Enabled = had[p.ID] != nil && had[p.ID].Enabled
	}
	for i := range out.Folders {
		f := &out.Folders[i]
		if f.From != nil {
			continue
		}
		name := f.Name
		if old, ok := wasFolder[name]; ok {
			name = old
		}
		k := slices.IndexFunc(mine.Folders, func(f config.Folder) bool { return f.Name == name && f.From == nil })
		f.Off = k >= 0 && mine.Folders[k].Off
	}
	runs := func(match func(*config.Profile) bool) ([]int, bool) {
		for i := range mine.Profiles {
			if match(&mine.Profiles[i]) {
				return mine.Profiles[i].Policies, true
			}
		}
		return nil, false
	}
	usual := usualPolicies(mine)
	for i := range out.Profiles {
		prof := &out.Profiles[i]
		on, ok := runs(func(p *config.Profile) bool { return p.ID == prof.ID })
		for _, r := range prof.Routers {
			if !ok {
				on, ok = runs(func(p *config.Profile) bool { return slices.Contains(p.Routers, r) })
			}
		}
		if !ok {
			on = usual
		}
		var left []int
		for _, id := range on {
			if alive[id] {
				left = append(left, id)
			}
		}
		prof.Policies = left
	}
	// Another folder, or none, switches nothing either.
	ran := map[int]bool{}
	for _, p := range mine.Policies {
		if mine.FolderOn(p) {
			ran[p.ID] = true
		}
	}
	for _, p := range out.Policies {
		if ran[p.ID] && !out.FolderOn(p) && runsSomewhere(out, p.ID) {
			closed := set{}
			for _, f := range chain(out, p.Folder) {
				closed[f.Name] = true
			}
			for i := range out.Folders {
				if closed[out.Folders[i].Name] {
					out.Folders[i].Off = false
				}
			}
		}
	}
	for i := range out.Policies {
		if p := &out.Policies[i]; had[p.ID] != nil && !ran[p.ID] && out.FolderOn(*p) {
			p.Enabled = false
			for k := range out.Profiles {
				out.Profiles[k].Policies = withoutIDs(out.Profiles[k].Policies, map[int]bool{p.ID: true})
			}
		}
	}
	return out
}

// usualPolicies are those that run where no router has its own profile.
func usualPolicies(c *config.Config) []int {
	if p, ok := c.Profile(c.DefaultProfile); ok {
		return p.Policies
	}
	var out []int
	for _, p := range c.Policies {
		if p.Enabled {
			out = append(out, p.ID)
		}
	}
	return out
}

func withoutIDs(all []int, gone map[int]bool) []int {
	var out []int
	for _, id := range all {
		if !gone[id] {
			out = append(out, id)
		}
	}
	return out
}

func runsSomewhere(c *config.Config, id int) bool {
	return slices.ContainsFunc(c.Policies, func(p config.Policy) bool { return p.ID == id && p.Enabled }) ||
		slices.ContainsFunc(c.Profiles, func(p config.Profile) bool { return p.Has(id) })
}

// uidsOn are the policies that are on, or are in some profile.
func uidsOn(c *config.Config) set {
	out := set{}
	for _, p := range c.Policies {
		if p.UID != "" && runsSomewhere(c, p.ID) {
			out[p.UID] = true
		}
	}
	return out
}

// runsIn are the policies (uids) that are on in each profile (its uid).
func runsIn(c *config.Config) map[string][]string {
	uids, out := map[int]string{}, map[string][]string{}
	for _, p := range c.Policies {
		if uids[p.ID] == "" {
			uids[p.ID] = p.UID
		}
	}
	for _, prof := range c.Profiles {
		if _, ok := out[prof.UID]; ok || prof.UID == "" {
			continue
		}
		on := []string{}
		for _, id := range prof.Policies {
			if u := uids[id]; u != "" {
				on = append(on, u)
			}
		}
		out[prof.UID] = on
	}
	return out
}
