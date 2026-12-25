package extension

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/match"
)

// What the Host does for extensions, and the doors it keeps. Engines pass on
// what a script wants, but one in another process may have been taken over:
// each door is looked at here, whatever an engine says.

// Mark says that something may hold what an extension was told: the sites
// that are visited, or the contents of pages. It follows what the extension
// writes and sends, from one to the next, so that Snake can say who could
// send that to the network.
type Mark struct {
	What string `json:"what"` // see the constants
	From string `json:"from"` // the match.ExtensionKey of who was told
}

const (
	KnowsSites    = "sites"
	KnowsContents = "contents"
)

// Marks are a set.
type Marks map[Mark]bool

// Sorted are the marks in an order that stays.
func (m Marks) Sorted() []Mark {
	return slices.SortedFunc(maps.Keys(m), func(a, b Mark) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.What, b.What))
	})
}

// add puts more in, and reports whether any was new.
func (m Marks) add(more Marks) (grew bool) {
	for x := range more {
		if !m[x] {
			m[x], grew = true, true
		}
	}
	return grew
}

const (
	// aMinute is how many messages an extension can send in a minute, and
	// waitMost how many can wait for one.
	aMinute  = 60
	waitMost = 64
)

// doors are what an extension has beyond its answers. Under Host.mu.
type doors struct {
	wishes []Wish
	access access
	from   map[string]bool // whose messages it takes
	// knows is what it could have been told since its code runs: its notes
	// end with that.
	knows Marks

	wait []question // for it, that nobody else waits for
	busy bool       // someone is at them

	since time.Time // the beginning of a minute
	sent  int       // in it
	lost  bool      // said that messages were lost in it
}

// doing is what the Host has for doors.
type doing struct {
	stores *Stores
	// marks are those of the areas. An area keeps them until the person
	// empties it, whatever is still in it. Under Host.mu.
	marks map[string]Marks
	// saved is told after each change of what Saved gives.
	saved func()
}

// behind is the Host as its engine sees it.
type behind struct {
	*Stores
	h *Host
}

func (b behind) commit(id uint64, d deeds) { b.h.commit(id, d) }

// reopen sets what k has behind its open doors. h.mu is held.
func (h *Host) reopen(k *known) {
	var open []Wish
	k.from = map[string]bool{}
	for _, w := range k.wishes {
		if !slices.Contains(k.Open, w.Door) {
			continue
		}
		open = append(open, w)
		if w.Kind == WishFrom {
			k.from[match.ExtensionKey(w.Name)] = true
		}
	}
	k.access = accessOf(k.Name, open)
	k.knows, k.wait = Marks{}, nil
	for _, area := range k.access.Stores {
		k.knows.add(h.marks[area])
	}
}

// tells notes what a question tells k, before it is asked. h.mu is held.
func (h *Host) tells(k *known, function string) {
	m := Mark{From: match.ExtensionKey(k.Name)}
	switch function {
	case OnConnection:
		m.What = KnowsSites
	case OnRequest, OnAnswer:
		m.What = KnowsContents
	default:
		return
	}
	k.knows[m] = true
}

// commit does what an extension wants, as far as its doors let it.
func (h *Host) commit(id uint64, d deeds) {
	h.mu.Lock()
	var k *known
	for _, one := range h.have {
		if one.id == id && id != 0 {
			k = one
		}
	}
	if k == nil {
		h.mu.Unlock()
		return // forgotten, or not allowed any more
	}
	changed := h.write(k, d.Writes)
	for _, s := range d.Sends {
		h.pass(k, s)
	}
	saved := h.saved
	h.mu.Unlock()
	if changed && saved != nil {
		saved()
	}
}

func (h *Host) write(k *known, all []Write) (changed bool) {
	var good []Write
	marked := map[string]bool{}
	for _, w := range all {
		if !k.access.reads(w.Area) || w.Name == "" || len(w.Name) > valueName || !utf8.ValidString(w.Name) || w.Value != nil && !utf8.ValidString(*w.Value) {
			continue
		}
		good = append(good, w)
		if marked[w.Area] {
			continue
		}
		marked[w.Area] = true
		// Before the values, as others read those without asking here.
		if h.marks[w.Area] == nil {
			h.marks[w.Area] = Marks{}
		}
		if h.marks[w.Area].add(k.knows) {
			changed = true
			for _, one := range h.have {
				if one.id != 0 && one.access.reads(w.Area) {
					one.knows.add(h.marks[w.Area])
				}
			}
		}
	}
	return h.stores.apply(good) || changed
}

func (h *Host) pass(k *known, s send) {
	if !slices.Contains(k.access.To, s.To) || len(s.Text) > TextLimit || !utf8.ValidString(s.Text) {
		return
	}
	now := h.now()
	if since := now.Sub(k.since); since < 0 || since >= time.Minute {
		k.since, k.sent, k.lost = now, 0, false
	}
	lose := func(why string) {
		if !k.lost {
			k.lost = true
			k.write(Line{Time: now, Text: why, Problem: true})
		}
	}
	if k.sent++; k.sent > aMinute {
		lose(fmt.Sprintf("it sent more than %d messages in a minute: the others are lost", aMinute))
		return
	}
	to := h.have[s.To]
	if to == nil || to.id == 0 || !to.from[match.ExtensionKey(k.Name)] {
		lose("the extension " + s.To + " takes no messages from this one: they are lost")
		return
	}
	if len(to.wait) >= waitMost {
		lose("the extension " + s.To + " does not keep up: messages are lost")
		return
	}
	to.knows.add(k.knows)
	h.post(to, question{Function: OnMessage, Body: &s.Text, Head: encode(struct {
		From string `json:"from"`
	}{k.Name})})
}

// post asks k something that nobody waits for, after what already does. h.mu
// is held.
func (h *Host) post(k *known, q question) {
	k.wait = append(k.wait, q)
	if !k.busy {
		k.busy = true
		go h.work(k)
	}
}

func (h *Host) work(k *known) {
	for {
		h.mu.Lock()
		if len(k.wait) == 0 || h.have[match.ExtensionKey(k.Name)] != k {
			k.wait, k.busy = nil, false
			h.mu.Unlock()
			return
		}
		q := k.wait[0]
		k.wait = k.wait[1:]
		name := k.Name
		h.mu.Unlock()
		err := h.ask(name, q, true, func(reply) *Error { return nil })
		if KindOf(err) == Busy {
			h.mu.Lock()
			k.write(Line{Time: h.now(), Text: "it was too busy for a message, which is lost", Problem: true})
			h.mu.Unlock()
		}
	}
}

// Saved is what is kept of a storage.
type Saved struct {
	Area   string            `json:"area"`
	Values map[string]string `json:"values,omitempty"`
	Marks  []Mark            `json:"marks,omitempty"`
}

// Saved are all storages that hold something or have marks.
func (h *Host) Saved() []Saved {
	h.mu.Lock()
	defer h.mu.Unlock()
	names := h.stores.used()
	for area := range h.marks {
		names = append(names, area)
	}
	slices.Sort(names)
	out := []Saved{}
	for _, area := range slices.Compact(names) {
		s := Saved{Area: area, Marks: h.marks[area].Sorted()}
		s.Values, _ = h.stores.all(area)
		if len(s.Values)+len(s.Marks) > 0 {
			out = append(out, s)
		}
	}
	return out
}

// Load puts back what Saved gave, before the first Set. saved is called after
// each change from then on; it must not call the Host, nor wait.
func (h *Host) Load(all []Saved, saved func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, s := range all {
		h.put(s)
	}
	h.saved = saved
}

func (h *Host) put(s Saved) {
	_, _, gen := h.stores.about(s.Area)
	h.stores.put(s.Area, s.Values, gen+1)
	delete(h.marks, s.Area)
	if len(s.Marks) > 0 {
		h.marks[s.Area] = Marks{}
		for _, m := range s.Marks {
			h.marks[s.Area][m] = true
		}
	}
	for _, k := range h.have {
		if k.id != 0 && k.access.reads(s.Area) {
			k.knows.add(h.marks[s.Area])
		}
	}
	h.engine.changed(s.Area)
}

// Put has s in place of what a storage holds. What scripts wrote and that did
// not arrive yet is lost.
func (h *Host) Put(s Saved) {
	h.mu.Lock()
	h.put(s)
	saved := h.saved
	h.mu.Unlock()
	if saved != nil {
		saved()
	}
}

// Storage is what a storage holds.
func (h *Host) Storage(area string) Saved {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := Saved{Area: area, Marks: h.marks[area].Sorted()}
	s.Values, _ = h.stores.all(area)
	return s
}

// Knows is what an extension could have been told since its code runs.
func (h *Host) Knows(name string) []Mark {
	h.mu.Lock()
	defer h.mu.Unlock()
	if k := h.have[match.ExtensionKey(name)]; k != nil {
		return k.knows.Sorted()
	}
	return nil
}
