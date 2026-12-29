package policysync

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// History says of each part of a document which change gave it its value, or took
// it out of a thing that is still there, and which changes the document knows of.
// By it two copies can be joined that did not come straight from one another
// (common): a thing that only one has was taken out in the other if that one knows
// of its change, and is new if not. Without it, a removed policy comes back from a
// copy that is late.
//
// A document without one was written by an app that does not know it. Only a Link
// gives it one again: the devices do not know what the links brought there.
type History struct {
	// Seen are the changes that the document knows of: of each writer all up to
	// this number.
	Seen map[string]int64
	// Line is that of the home device (synchome.Info) when it was written: in
	// another one the document was put back from an earlier copy, on purpose. The
	// first document of a home device has none, so a new link does not see that
	// just that one was put back.
	Line string
	// By is the link that wrote last: its State is what both had then. "": none
	// did since the history began.
	By string
	at map[string]change // see of
	// gone are the parts that were taken out of what is still there.
	gone map[string]change
}

// change is one round of one writer. No writer uses a number twice, or a part would
// be known where it never was, and so be taken out.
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
	return h.at[usual(thingOf(p))]
}

// thingOf is the policy, or whatever else, that the part is of.
func thingOf(p string) string {
	names := strings.SplitN(p, apartBy, 3)
	return strings.Join(names[:min(2, len(names))], apartBy)
}

// usual is where the change of most parts of a thing is.
func usual(thing string) string { return thing + apartBy }

// isSet: the part is an entry of a set. One that is not in it was never there, or
// is out by the thing's other word.
func isSet(p string) bool {
	names := strings.SplitN(p, apartBy, 4)
	k := slices.Index(partKinds[:], names[0])
	return len(names) == 4 && k >= 0 && slices.Contains(sets[kind(k)], names[2])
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

var (
	escaped   = strings.NewReplacer("\x1e", "\x1e0", apartBy, "\x1e1")
	unescaped = strings.NewReplacer("\x1e0", "\x1e", "\x1e1", apartBy)
)

func part(names ...string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = escaped.Replace(n)
	}
	return strings.Join(out, apartBy)
}

// namesOf undoes part.
func namesOf(p string) []string {
	out := strings.Split(p, apartBy)
	for i, n := range out {
		out[i] = unescaped.Replace(n)
	}
	return out
}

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
	h := &History{Seen: map[string]int64{}, at: map[string]change{}, gone: map[string]change{}}
	var had []map[string]any
	for _, o := range from {
		had = append(had, o.parts())
		for by, n := range o.History.Seen {
			h.Seen[by] = max(h.Seen[by], n)
		}
		h.Line, h.By = cmp.Or(h.Line, o.History.Line), cmp.Or(h.By, o.History.By)
	}
	now := d.parts()
	for p, v := range now {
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
	things := set{}
	for p := range h.at {
		things[thingOf(p)] = true
	}
	for i, o := range from {
		for p := range had[i] {
			if _, ok := now[p]; !ok && things[thingOf(p)] && h.gone[p].n == 0 && !isSet(p) {
				h.gone[p] = c
			}
		}
		for p, was := range o.History.gone {
			if _, ok := now[p]; !ok && things[thingOf(p)] && (h.gone[p].n == 0 || h.gone[p] == c) {
				h.gone[p] = was
			}
		}
	}
	for _, at := range h.gone {
		if at == c {
			h.Seen[c.by] = c.n
		}
	}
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
// both did, one that neither has. Where the histories say that both did, had (nil:
// there is none) can know better: it is what both came from once. It counts only
// if it is the last that they had in common (alone: nobody else joined them since),
// or it would hide that both changed something.
func common(mine, theirs, had *Doc, alone bool) *Doc {
	d := &Doc{Format: Format, Tunnels: map[string]Tunnel{}, Routers: map[string]string{}}
	here, there, before := mine.parts(), theirs.parts(), had.clone().parts()
	was := map[string]any{}
	for p, v := range there {
		x, both := here[p]
		old, ok := before[p]
		switch at := theirs.History.of(p); {
		case mine.History.knows(at):
			was[p] = v // or taken out here
		case both && theirs.History.knows(mine.History.of(p)):
			was[p] = x
		case ok && alone:
			was[p] = old
		case !both && mine.History.gone[p].n > 0 && !theirs.History.knows(mine.History.gone[p]):
			was[p] = neither(v)
		}
	}
	for p, v := range here {
		if _, both := there[p]; both {
			continue
		}
		old, ok := before[p]
		switch {
		case theirs.History.knows(mine.History.of(p)):
			was[p] = v
		case ok && alone:
			was[p] = old
		case theirs.History.gone[p].n > 0 && !mine.History.knows(theirs.History.gone[p]):
			was[p] = neither(v)
		}
	}
	// One that only the home device's document has, iCloud was never told of. It
	// had it if the two had it once.
	maps.DeleteFunc(was, func(p string, _ any) bool {
		_, there := there[p]
		_, once := before[p]
		return !there && !once && strings.HasPrefix(p, part("tunnels", ""))
	})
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
		v, names := was[p], namesOf(p)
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

// neither is a value of a part that no document has.
func neither(v any) any {
	if f, ok := v.(Fields); ok {
		out := Fields{}
		for k := range f {
			out[k] = apartBy
		}
		return out
	}
	return apartBy
}

// same leaves out who wrote it.
func (h *History) same(o *History) bool {
	if h == nil || o == nil {
		return h == o
	}
	return h.Line == o.Line && maps.Equal(h.Seen, o.Seen) && maps.Equal(h.at, o.at) && maps.Equal(h.gone, o.gone)
}

func (h *History) clone() *History {
	return &History{maps.Clone(h.Seen), h.Line, h.By, maps.Clone(h.at), maps.Clone(h.gone)}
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
		out[usual(t)] = most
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
	By      string         `json:"by,omitempty"`
	At      map[string]any `json:"at"`
	Gone    map[string]any `json:"gone,omitempty"`
}

func (h *History) MarshalJSON() ([]byte, error) {
	s := storedHistory{Writers: append([]string{}, sorted(h.Seen)...), Seen: []int64{}, Line: h.Line, By: h.By, At: map[string]any{}, Gone: map[string]any{}}
	number := map[string]int{}
	for i, w := range s.Writers {
		s.Seen, number[w] = append(s.Seen, h.Seen[w]), i
	}
	write := func(all map[string]change, to map[string]any) {
		for p, c := range all {
			names, m := namesOf(p), to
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
	}
	write(h.at, s.At)
	write(h.gone, s.Gone)
	return json.Marshal(s)
}

func (h *History) UnmarshalJSON(data []byte) error {
	var s storedHistory
	if json.Unmarshal(data, &s) != nil || len(s.Writers) != len(s.Seen) {
		return ErrUnreadable
	}
	*h = History{Seen: map[string]int64{}, Line: s.Line, By: s.By, at: map[string]change{}, gone: map[string]change{}}
	for i, w := range s.Writers {
		if s.Seen[i] < 1 || s.Seen[i] > mostCounted || h.Seen[w] != 0 {
			return ErrUnreadable
		}
		h.Seen[w] = s.Seen[i]
	}
	var read func(to map[string]change, m map[string]any, names []string) bool
	read = func(to map[string]change, m map[string]any, names []string) bool {
		for k, v := range m {
			at := append(slices.Clone(names), k)
			switch v := v.(type) {
			case map[string]any:
				if !read(to, v, at) {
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
				if slices.Contains([]string{"folders", "lists", "mitm_lists"}, at[0]) && len(at) > 1 {
					at[1] = norm.NFC.String(at[1]) // as the names are read (spelled)
				}
				to[part(at...)] = change{s.Writers[i], c}
			default:
				return false
			}
		}
		return true
	}
	if !read(h.at, s.At, nil) || !read(h.gone, s.Gone, nil) {
		return ErrUnreadable
	}
	for p := range h.gone {
		// Only what is in a thing.
		names := namesOf(p)
		if len(names) < 3 || names[0] != "global" && names[0] != "dns" && !slices.Contains(partKinds[:], names[0]) {
			return ErrUnreadable
		}
	}
	return nil
}
