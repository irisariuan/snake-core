package policysync

import (
	"maps"
	"slices"
	"strings"
)

// Twins are policies, profiles and exits of this device that are the same as
// ones in the document, though each device made its own: their uids here and
// there.
//
// switches says whether one that is on and one that is off differ, sameList
// whether this device's exit (its uid; also a policy's, where one says what it
// shares) uses just these tunnels of the document.
func Twins(base, mine, theirs *Doc, switches bool, sameList func(uid string, tunnels []string) bool) map[string]string {
	out := map[string]string{}
	base = base.clone()
	pair := func(k kind, alike func(m, t Fields) bool) {
		b, n, t := setOf(keys(*base.list(k), "uid")), *mine.list(k), *theirs.list(k)
		here, there := setOf(keys(n, "uid")), setOf(keys(t, "uid"))
		var free []Fields
		for _, f := range t {
			if u := f.text("uid"); !b[u] && !here[u] {
				free = append(free, f)
			}
		}
		for _, f := range n {
			u := f.text("uid")
			if b[u] || there[u] {
				continue
			}
			if i := slices.IndexFunc(free, func(t Fields) bool { return alike(f, t) }); i >= 0 {
				out[u] = free[i].text("uid")
				free = slices.Delete(free, i, i+1)
			}
		}
	}
	key := func(f Fields) string { return nameKey(f.text("name")) }
	users := func(e Fields, d *Doc) string {
		var out []string
		for _, p := range d.Policies {
			if slices.Contains(p.exitsNamed(), e.text("uid")) {
				out = append(out, "- "+key(p))
			}
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	// Where each device chooses, the tunnels are no difference.
	agree := func(m, t Fields, but ...string) bool {
		usual := m.share() == ShareSaved && t.share() == ShareSaved
		but = append(but, "uid", ownTunnels)
		if !usual {
			but = append(but, apart, "tunnels")
		}
		if !m.without(but...).same(t.without(but...)) {
			return false
		}
		return usual || m.share() == ShareNone || t.share() == ShareNone || sameList(m.text("uid"), t.texts("tunnels"))
	}
	// Policies name profiles and exits, so these are paired first.
	pair(profiles, func(m, t Fields) bool { return key(m) == key(t) })
	pair(exits, func(m, t Fields) bool {
		_, here := m["name"]
		_, there := t["name"]
		if here && there {
			return key(m) == key(t) && agree(m, t, "name")
		}
		// One without a name in the document: the policies that have it tell.
		u := users(m, mine)
		return u != "" && u == users(t, theirs) && agree(m, t, "name")
	})
	known := maps.Clone(out)
	now := func(v any) any {
		if s, ok := v.(string); ok && known[s] != "" {
			return known[s]
		}
		return v
	}
	pair(policies, func(m, t Fields) bool {
		m = maps.Clone(m)
		m.put("exit", now(m["exit"]))
		in := Fields{}
		for p, exit := range m.fields("exits") {
			in[now(p).(string)] = now(exit)
		}
		m.put("exits", in)
		if switches {
			return agree(m, t)
		}
		return agree(m, t, "enabled")
	})
	return out
}
