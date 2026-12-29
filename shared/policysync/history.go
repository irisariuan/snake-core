package policysync

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// History says of each part of a document which change gave it its value, and
// which changes the document knows of. By it two copies can be joined that did
// not come straight from one another (Doc.since): where one lacks a part, it was
// taken out there if that copy knows of the change that the other one has, and is
// new if not. Without it, a removed rule comes back from a copy that is late.
//
// A document without one was written by an app that does not know it.
type History struct {
	// Seen are the changes that the document knows of: of each writer all up to
	// this number.
	Seen map[string]int64
	// Line is that of the home device (synchome.Info) when it was written: in
	// another one the document was put back from an earlier copy, on purpose.
	Line string
	at   map[string]change // see of
}

// change is one round of one writer. No writer uses a number twice.
type change struct {
	by string
	n  int64
}

func (h *History) knows(c change) bool { return c.n > 0 && h.Seen[c.by] >= c.n }

// of is the change of a part; none: the history does not say it. What most
// parts of a thing have is there once, by the unit "".
func (h *History) of(p string) change {
	if c, ok := h.at[p]; ok {
		return c
	}
	return h.at[part(thingOf(p), "")]
}

// thingOf is the policy, or whatever else, that the part is of.
func thingOf(p string) string {
	names := strings.SplitN(p, apartBy, 3)
	return part(names[:min(2, len(names))]...)
}

// nextOf is the number of the writer's next change; the histories are all that it
// may have written in.
func nextOf(by string, all ...*History) change {
	c := change{by, 1}
	for _, h := range all {
		if h != nil {
			c.n = max(c.n, h.Seen[by]+1)
		}
	}
	return c
}

// apartBy is between the names of a part: its kind, its key, and its unit.
const apartBy = "\x1f"

func part(names ...string) string { return strings.Join(names, apartBy) }

// sets are the fields that are sets: each entry is a part.
var sets = map[kind][]string{profiles: {"policies", "routers"}, exits: {ownTunnels}}

var partKinds = [kinds]string{"policies", "profiles", "folders", "lists", "mitm_lists", "extensions", "exits"}

// parts are all values in the document that change on their own.
func (d *Doc) parts() map[string]any {
	out := map[string]any{}
	add := func(f Fields, sets []string, names ...string) {
		for u, v := range unitsOf(f) {
			at := append(slices.Clone(names), u)
			if slices.Contains(sets, u) {
				for _, x := range texts(v) {
					out[part(append(at, x)...)] = true
				}
				continue
			}
			if group, rest, in := strings.Cut(u, "/"); in && slices.Contains(nested, group) {
				at = append(slices.Clone(names), group, rest)
			}
			out[part(at...)] = v
		}
	}
	for k := range kinds {
		all := *d.list(k)
		for _, f := range all {
			add(f, sets[k], partKinds[k], f.text(k.key()))
		}
		if len(all) > 0 {
			out[part("order", partKinds[k])] = keys(all, k.key())
		}
	}
	add(d.Global, nil, "global", "")
	add(d.DNS, nil, "dns", "")
	if d.DefaultProfile != "" {
		out["default_profile"] = d.DefaultProfile
	}
	for ref, t := range d.Tunnels {
		out[part("tunnels", ref)] = t
	}
	return out
}

// samePart compares two values of a part. Of an order only what both have
// counts: the rest came or went.
func samePart(a, b any) bool {
	x, ok := a.([]string)
	if !ok {
		return same(a, b)
	}
	y, _ := b.([]string)
	inX, inY := setOf(x), setOf(y)
	return slices.Equal(filter(x, func(s string) bool { return inY[s] }), filter(y, func(s string) bool { return inX[s] }))
}

// stamped is the history of d, which came from these documents by the change c:
// a part goes on with the first of them that has the same.
func (d *Doc) stamped(c change, from ...*Doc) *History {
	h := &History{Seen: map[string]int64{}, at: map[string]change{}}
	var had []map[string]any
	for _, o := range from {
		had = append(had, o.parts())
		for by, n := range o.History.Seen {
			h.Seen[by] = max(h.Seen[by], n)
		}
		h.Line = cmp.Or(h.Line, o.History.Line)
	}
	for p, v := range d.parts() {
		at := c
		for i, o := range from {
			if old, ok := had[i][p]; ok && samePart(old, v) {
				if was := o.History.of(p); was.n > 0 {
					at = was
					break
				}
			}
		}
		if h.at[p] = at; at == c {
			h.Seen[c.by] = c.n
		}
	}
	h.at = compact(h.at)
	return h
}

// adopt gives the document a history if it has none: what differs from was, that
// it goes on from, is the change c. Where it goes on from nothing that is known
// (was is nil), all of it is new, by a writer of its own.
func (d *Doc) adopt(was *Doc, c change, newID func() string) {
	if d.History != nil {
		return
	}
	if was == nil || was.History == nil {
		d.History = d.stamped(change{newID(), 1})
		return
	}
	d.History = d.stamped(c, was)
	now := d.parts()
	for p := range was.parts() {
		if _, ok := now[p]; !ok {
			d.History.Seen[c.by] = c.n // it took something out
		}
	}
}

// common is what mine and theirs both come from, as far as a Merge has to know:
// where only one of them changed a part, it has the other one's value, and where
// both did, none.
func common(mine, theirs *Doc) *Doc {
	d := &Doc{Format: Format, Tunnels: map[string]Tunnel{}, Routers: map[string]string{}}
	here, there := mine.parts(), theirs.parts()
	was := map[string]any{}
	for p, v := range there {
		if _, both := here[p]; mine.History.knows(theirs.History.of(p)) {
			was[p] = v // or taken out here
		} else if both && theirs.History.knows(mine.History.of(p)) {
			was[p] = here[p]
		}
	}
	for p, v := range here {
		if _, both := there[p]; !both && theirs.History.knows(mine.History.of(p)) {
			was[p] = v
		}
	}
	type thing struct {
		kind int
		name string
	}
	things := map[thing]units{}
	of := func(k int, name string) units {
		t := thing{k, name}
		if things[t] == nil {
			things[t] = units{}
		}
		return things[t]
	}
	var global, dns units
	for _, p := range sorted(was) {
		v, names := was[p], strings.Split(p, apartBy)
		switch k := slices.Index(partKinds[:], names[0]); {
		case names[0] == "default_profile":
			d.DefaultProfile = v.(string)
		case names[0] == "tunnels":
			d.Tunnels[names[1]] = v.(Tunnel)
		case names[0] == "global":
			if global == nil {
				global = units{}
			}
			global[names[2]] = v
		case names[0] == "dns":
			if dns == nil {
				dns = units{}
			}
			dns[names[2]] = v
		case k < 0: // an order
		case len(names) > 3 && slices.Contains(sets[kind(k)], names[2]):
			u := of(k, names[1])
			all, _ := u[names[2]].([]any)
			u[names[2]] = append(slices.Clone(all), names[3])
		default:
			of(k, names[1])[strings.Join(names[2:], "/")] = v
		}
	}
	d.Global, d.DNS = global.fields(), dns.fields()
	for t, u := range things {
		f, k := u.fields(), kind(t.kind)
		f[k.key()] = t.name
		*d.list(k) = append(*d.list(k), f)
	}
	for k := range kinds {
		// The order of who did not move anything. Did both, theirs is used.
		p := part("order", partKinds[k])
		first, then := theirs, mine
		if !mine.History.knows(theirs.History.of(p)) {
			first, then = mine, theirs
		}
		order, _ := mergedOrder(nil, keys(*then.list(k), k.key()), keys(*first.list(k), k.key()))
		rank := ranks(order)
		slices.SortFunc(*d.list(k), func(a, b Fields) int { return cmp.Compare(rank[a.text(k.key())], rank[b.text(k.key())]) })
	}
	return d
}

func (h *History) same(o *History) bool {
	if h == nil || o == nil {
		return h == o
	}
	return h.Line == o.Line && maps.Equal(h.Seen, o.Seen) && maps.Equal(h.at, o.at)
}

func (h *History) clone() *History {
	return &History{maps.Clone(h.Seen), h.Line, maps.Clone(h.at)}
}

// compact says once what most parts of a thing have.
func compact(at map[string]change) map[string]change {
	things := map[string][]string{}
	for _, p := range sorted(at) {
		t := thingOf(p)
		things[t] = append(things[t], p)
	}
	out := map[string]change{}
	for t, parts := range things {
		if len(parts) == 1 && parts[0] == t {
			out[t] = at[t]
			continue
		}
		count, most := map[change]int{}, change{}
		for _, p := range parts {
			c := at[p]
			if count[c]++; count[c] > count[most] {
				most = c
			}
		}
		out[part(t, "")] = most
		for _, p := range parts {
			if at[p] != most {
				out[p] = at[p]
			}
		}
	}
	return out
}

// storedHistory has numbers for the writers. Ids are whole keys, as renameIDs
// needs them.
type storedHistory struct {
	Writers []string       `json:"writers"`
	Seen    []int64        `json:"seen"`
	Line    string         `json:"line,omitempty"`
	At      map[string]any `json:"at"`
}

func (h *History) MarshalJSON() ([]byte, error) {
	s := storedHistory{Writers: sorted(h.Seen), Seen: []int64{}, Line: h.Line, At: map[string]any{}}
	number := map[string]int{}
	for i, w := range s.Writers {
		s.Seen, number[w] = append(s.Seen, h.Seen[w]), i
	}
	for p, c := range h.at {
		names, m := strings.Split(p, apartBy), s.At
		for _, n := range names[:len(names)-1] {
			o, _ := m[n].(map[string]any)
			if o == nil {
				o = map[string]any{}
				m[n] = o
			}
			m = o
		}
		m[names[len(names)-1]] = strconv.Itoa(number[c.by]) + "." + strconv.FormatInt(c.n, 10)
	}
	return json.Marshal(s)
}

func (h *History) UnmarshalJSON(data []byte) error {
	var s storedHistory
	if json.Unmarshal(data, &s) != nil || len(s.Writers) != len(s.Seen) {
		return ErrUnreadable
	}
	*h = History{Seen: map[string]int64{}, Line: s.Line, at: map[string]change{}}
	for i, w := range s.Writers {
		if s.Seen[i] < 1 || s.Seen[i] > mostCounted || h.Seen[w] != 0 {
			return ErrUnreadable
		}
		h.Seen[w] = s.Seen[i]
	}
	var read func(m map[string]any, names []string) bool
	read = func(m map[string]any, names []string) bool {
		for k, v := range m {
			at := append(slices.Clone(names), k)
			switch v := v.(type) {
			case map[string]any:
				if !read(v, at) {
					return false
				}
			case string:
				who, n, _ := strings.Cut(v, ".")
				i, err1 := strconv.Atoi(who)
				c, err2 := strconv.ParseInt(n, 10, 64)
				// A change that the document does not know of itself could never
				// be known to have been taken out.
				if err1 != nil || err2 != nil || i < 0 || i >= len(s.Writers) || c < 1 || c > s.Seen[i] {
					return false
				}
				h.at[part(at...)] = change{s.Writers[i], c}
			default:
				return false
			}
		}
		return true
	}
	if !read(s.At, nil) {
		return ErrUnreadable
	}
	return nil
}
