package extension

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"time"
	"unicode/utf8"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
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
	// declares are the names it adds to the rules.
	declares []*hiss.Declared
	access   access
	from     map[string]bool // whose messages it takes
	// knows is what it could have been told since its code runs: its notes
	// end with that.
	knows Marks
	// could is what it could come to know with the doors that are open now.
	could Marks
	sites *match.Set // it reaches
	loads []*download
	// life ends with the open doors (end): so does what is on its way.
	life context.Context
	end  context.CancelFunc

	wait  []errand // for it, that nobody else waits for
	heavy int      // bytes in them
	busy  bool     // someone is at them

	since     time.Time // the beginning of a minute
	sent      int       // messages in it
	starts    int       // triggers in it
	unstarted lost      // what its log said of them in it
	calls     int       // requests in it
	lost      bool      // said in it that something was lost
	flying    int       // requests that are on their way
}

// errand is something to tell an extension; done, if not nil, gets what became
// of it.
type errand struct {
	question
	id   uint64 // the known.id then
	done func(error)
}

// doing is what the Host has for doors.
type doing struct {
	stores *Stores
	// marks are those of the areas. An area keeps them until the person
	// empties it, whatever is still in it. Under Host.mu.
	marks map[string]Marks
	// gone are those that were shut a moment ago, by the id they had: what
	// they wrote can still come, and others may have read it.
	gone map[uint64]*ghost
	// saved is told after each change of what Keep gives.
	saved func()

	carrier Carrier
	fetched map[string]time.Time // the last download, by fetchedKey
	clock   *time.Timer          // for the next one
}

// ghost is what is left of a known that was shut.
type ghost struct {
	access access
	knows  Marks
}

// behind is the Host as its engine sees it.
type behind struct {
	*Stores
	h *Host
}

func (b behind) commit(id uint64, d deeds) { b.h.commit(id, d) }

// reopen sets what k has behind its open doors. h.mu is held.
func (h *Host) reopen(k *known) {
	open := k.openWishes()
	k.from, k.loads = map[string]bool{}, nil
	for _, w := range open {
		switch w.Kind {
		case WishFrom:
			k.from[match.ExtensionKey(w.Name)] = true
		case WishDownload, WishTimer:
			d := &download{Wish: w}
			d.due(h.fetched[fetchedKey(k.Name, w)], h.wall())
			k.loads = append(k.loads, d)
		}
	}
	k.access = accessOf(k.Name, open)
	k.access.Watch = k.Watch
	k.sites = match.MustCompile(k.access.Sites)
	k.life, k.end = context.WithCancel(context.Background())
	k.knows, k.wait, k.heavy = Marks{}, nil, 0
	for _, area := range k.access.Stores {
		k.knows.add(h.marks[area])
	}
}

// shut ends what runs of k, and what it has on its way. h.mu is held.
func (h *Host) shut(k *known) {
	id := k.id
	h.engine.forget(id)
	h.gone[id] = &ghost{k.access, k.knows}
	time.AfterFunc(10*time.Second, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.gone, id)
	})
	k.id = 0
	k.end()
}

// openWishes are those whose doors are open.
func (k *known) openWishes() (open []Wish) {
	for _, w := range k.wishes {
		if w.Kind == WishExcept || slices.Contains(k.Open, w.Door) {
			open = append(open, w)
		}
	}
	return open
}

// tells notes what a question tells k, before it is asked. h.mu is held.
func (h *Host) tells(k *known, function string) {
	m := Mark{From: match.ExtensionKey(k.Name)}
	switch function {
	case OnConnection:
		m.What = KnowsSites
	case OnRequest, OnAnswer, OnWebSocket:
		m.What = KnowsContents
	case OnCall:
		m.What = KnowsSites
		if _, contents := asksOf(k.declares); contents {
			k.knows[m] = true
			m.What = KnowsContents
		}
	default:
		return
	}
	k.knows[m] = true
	if m.What == KnowsContents {
		k.knows.add(h.marks[pages])
	}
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
		// Forgotten, or not allowed any more. The values do not count, but
		// others may have read them in the engine's copy.
		if g := h.gone[id]; g != nil {
			for _, w := range d.Writes {
				if g.access.reads(w.Area) && !(g.access.Watch && w.aside && !onlyHere(w.Area)) {
					h.told(w.Area, g.knows)
					h.engine.changed(w.Area)
				}
			}
		}
		h.mu.Unlock()
		return
	}
	changed := h.write(k, d.Writes)
	for _, s := range d.Sends {
		h.pass(k, s)
	}
	for _, c := range d.Calls {
		h.fetch(k, c)
	}
	saved := h.saved
	h.mu.Unlock()
	if changed && saved != nil {
		saved()
	}
}

const notSaved = "a value was not saved: the storages are full"

func (h *Host) write(k *known, all []Write) (changed bool) {
	var good []Write
	marked, last, grew := map[string]bool{}, map[string]int64{}, map[string]bool{}
	for _, w := range all {
		if !k.access.reads(w.Area) || w.Name == "" || len(w.Name) > valueName || !legal(w.Name) || w.Value != nil && !legal(*w.Value) {
			continue
		}
		if k.Watch && !onlyHere(w.Area) {
			k.would(h, "set the value "+w.Name+" in a storage that others read")
			if !w.aside { // only a process that was taken over
				h.told(w.Area, k.knows)
				h.engine.changed(w.Area)
			}
			continue
		}
		good = append(good, w)
		if marked[w.Area] {
			continue
		}
		marked[w.Area], last[w.Area] = true, h.stores.lastOf(w.Area)
		// Before the values, as others read those without asking here.
		if h.marks[w.Area] == nil {
			h.marks[w.Area] = Marks{}
		}
		if h.marks[w.Area].add(k.knows) {
			changed, grew[w.Area] = true, true
			h.told(w.Area, h.marks[w.Area])
		}
	}
	did, full := h.stores.apply(good)
	for area := range marked {
		if grew[area] || h.stores.lastOf(area) != last[area] {
			h.stores.date(area, h.marks[area])
		}
	}
	for area := range full {
		h.engine.changed(area)
		k.lose(h.now(), notSaved)
		for _, m := range h.marks {
			k.knows.add(m) // that they are full says something about the others
		}
	}
	return did || changed
}

// told has all that read an area know what may be in it. h.mu is held.
func (h *Host) told(area string, m Marks) {
	for _, one := range h.have {
		if one.id != 0 && one.access.reads(area) {
			one.knows.add(m)
		}
	}
}

// passes reports whether k may go on with pages: not if it could put
// something into them that it got through a door and that the person was not
// told of. h.mu is held.
func (k *known) passes() bool { return !joined(k.openWishes()) || k.opened() }

func tooKnowing() *Error {
	return &Error{Kind: NotAllowed, Message: "it could know more by now than you were told, and pass that on in pages: allow it again"}
}

// changed notes what an extension may have put into a page or a request, or
// says that it must not: it can have been told more while it looked at it.
func (h *Host) changed(name string, before Message, c Change) *Error {
	after := c.Message
	if !c.Block && !c.Reply && after.Body == nil && after.URL == before.URL && after.Method == before.Method &&
		after.Status == before.Status && maps.EqualFunc(after.Headers, before.Headers, slices.Equal[[]string]) {
		return nil
	}
	return h.wrote(name)
}

// wrote is changed for what is known to be a change.
func (h *Host) wrote(name string) *Error {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := h.have[match.ExtensionKey(name)]
	if k == nil {
		return missing().Err
	}
	if !k.passes() {
		return tooKnowing()
	}
	knows := k.knows
	if !joined(k.openWishes()) {
		knows = without(knows, Mark{KnowsSites, match.ExtensionKey(k.Name)})
	}
	if h.marks[pages] == nil {
		h.marks[pages] = Marks{}
	}
	h.marks[pages].add(knows)
	return nil
}

// legal says whether a text of a script is what the script's desk gives.
func legal(s string) bool { return utf8.ValidString(s) }

func (h *Host) pass(k *known, s send) {
	if !slices.Contains(k.access.To, s.To) || len(s.Text) > TextLimit || !legal(s.Text) {
		return
	}
	h.minute(k)
	lose := func(why string) { k.lose(h.now(), why) }
	if k.sent++; k.sent > aMinute {
		lose(fmt.Sprintf("it sent more than %d messages in a minute: the others are lost", aMinute))
		return
	}
	if k.Watch {
		k.would(h, "send a message to "+s.To)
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
	h.post(to, sentQuestion(k.Name, s.Text), nil)
}

// sentQuestion tells an extension what another one sent.
func sentQuestion(from, text string) question {
	return question{Function: OnMessage, Body: &text, Head: encode(struct {
		From string `json:"from"`
	}{from})}
}

func (q question) size() int {
	if q.Body == nil {
		return len(q.Head)
	}
	return len(q.Head) + len(*q.Body)
}

// minute begins to count anew when one is over.
func (h *Host) minute(k *known) {
	now := h.now()
	if since := now.Sub(k.since); since < 0 || since >= time.Minute {
		k.since, k.sent, k.starts, k.calls, k.lost, k.unstarted = now, 0, 0, 0, false, 0
	}
}

// lose writes once in a minute that something was lost.
func (k *known) lose(now time.Time, why string) {
	if !k.lost {
		k.lost = true
		k.write(Line{Time: now, Text: why, Problem: true})
	}
}

// post asks k something that nobody waits for, after what already does, if
// that is not too much. h.mu is held.
func (h *Host) post(k *known, q question, done func(error)) {
	size := q.size()
	h.minute(k)
	if len(k.wait) >= waitMost || len(k.wait) > 0 && k.heavy+size > 4*h.limits.Body {
		k.lose(h.now(), "it does not keep up: messages or answers are lost")
		if done != nil {
			go done(&Error{Kind: Busy, Message: "it does not keep up"})
		}
		return
	}
	k.wait, k.heavy = append(k.wait, errand{q, k.id, done}), k.heavy+size
	if !k.busy {
		k.busy = true
		go h.work(k)
	}
}

func (h *Host) work(k *known) {
	for {
		h.mu.Lock()
		if len(k.wait) == 0 || h.have[match.ExtensionKey(k.Name)] != k {
			k.wait, k.heavy, k.busy = nil, 0, false
			h.mu.Unlock()
			return
		}
		q := k.wait[0]
		k.wait[0] = errand{}
		k.wait, k.heavy = k.wait[1:], k.heavy-q.size()
		name := k.Name
		h.mu.Unlock()
		_, err := h.ask(name, q.id, q.question, true, func(reply, bool) *Error { return nil })
		if q.done != nil {
			q.done(err)
		} else if kind := KindOf(err); kind == Busy || kind == Large {
			h.mu.Lock()
			k.write(Line{Time: h.now(), Text: "a message or an answer is lost: " + err.Error(), Problem: true})
			h.mu.Unlock()
		}
	}
}

// Saved is what is kept of a storage.
type Saved struct {
	Area   string            `json:"area"`
	Values map[string]string `json:"values,omitempty"`
	Marks  []Mark            `json:"marks,omitempty"`
	// Past is of one in iCloud.
	Past *Past `json:"past,omitempty"`
}

// Kept is what is to outlast the program.
type Kept struct {
	Stores []Saved `json:"stores"`
	// Fetched is when each download came last, and each timer of an hour or more.
	Fetched map[string]time.Time `json:"fetched,omitempty"`
	// Newest is the latest time seen in iCloud.
	Newest int64 `json:"newest,omitempty"`
}

// Keep gives all storages that hold something or have marks, and what else is
// to be saved.
func (h *Host) Keep() Kept {
	h.mu.Lock()
	defer h.mu.Unlock()
	names := h.stores.used()
	for area := range h.marks {
		if area != pages { // of now only
			names = append(names, area)
		}
	}
	names = append(names, h.stores.pasts()...)
	slices.Sort(names)
	out := []Saved{}
	for _, area := range slices.Compact(names) {
		s := Saved{Area: area, Marks: h.marks[area].Sorted(), Past: h.stores.pastOf(area)}
		s.Values, _ = h.stores.all(area)
		if len(s.Values)+len(s.Marks) > 0 || s.Past != nil {
			out = append(out, s)
		}
	}
	return Kept{out, maps.Clone(h.fetched), h.stores.seen()}
}

// Load puts back what Keep gave, best before the first Set. saved is called after
// each change from then on; it must not call the Host, nor wait.
func (h *Host) Load(all Kept, saved func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, area := range slices.Concat(h.stores.used(), h.stores.pasts()) {
		h.put(Saved{Area: area})
	}
	maps.DeleteFunc(h.marks, func(area string, _ Marks) bool { return area != pages })
	for _, s := range all.Stores {
		h.put(s)
	}
	h.stores.saw(all.Newest)
	h.fetched = map[string]time.Time{}
	maps.Copy(h.fetched, all.Fetched)
	for _, k := range h.have {
		for _, d := range k.loads {
			d.due(h.fetched[fetchedKey(k.Name, d.Wish)], h.wall())
		}
	}
	h.plan()
	h.saved = saved
}

func (h *Host) put(s Saved) {
	_, _, gen := h.stores.about(s.Area)
	h.stores.put(s.Area, s.Values, gen+1)
	if s.Past != nil {
		// What found no room here is not one that was taken out.
		is, _ := h.stores.all(s.Area)
		for name := range s.Values {
			if _, fits := is[name]; !fits {
				delete(s.Past.Times, name)
			}
		}
	}
	h.stores.setPast(s.Area, s.Past)
	h.setMarks(s.Area, s.Marks)
	h.engine.changed(s.Area)
}

func (h *Host) setMarks(area string, all []Mark) {
	delete(h.marks, area)
	if len(all) > 0 {
		h.marks[area] = Marks{}
		for _, m := range all {
			h.marks[area][m] = true
		}
	}
	h.told(area, h.marks[area])
	h.foresee(h.have)
}

// Tidy forgets what no extension asks for any more: storages with their marks,
// and when downloads came. sources are all of the settings.
func (h *Host) Tidy(sources []Source) {
	areas, loads := map[string]bool{pages: true}, map[string]bool{}
	for _, s := range sources {
		wishes, _ := Wishes(s.Code)
		for _, w := range wishes {
			if w.Kind == WishDownload || w.Kind == WishTimer {
				loads[fetchedKey(s.Name, w)] = true
			} else if a := w.Area(s.Name); a != "" {
				areas[a] = true
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	did := false
	for _, a := range slices.Concat(h.stores.used(), h.stores.pasts(), slices.Collect(maps.Keys(h.marks))) {
		if areas[a] {
			continue
		}
		s := Saved{Area: a}
		if t := h.emptied(a); t > 0 {
			s.Past = &Past{Cleared: t} // the other devices may not know yet
		}
		h.put(s)
		did = true
	}
	for key := range h.fetched {
		if !loads[key] {
			delete(h.fetched, key)
			did = true
		}
	}
	if did && h.saved != nil {
		h.saved()
	}
}

// Put has s in place of what a storage holds. What scripts wrote and that did
// not arrive yet is lost.
func (h *Host) Put(s Saved) {
	h.mu.Lock()
	if InCloud(s.Area) {
		s.Past = h.stores.clearedNow(s.Values, s.Marks) // on the other devices too
	}
	h.put(s)
	if len(s.Values) == 0 {
		h.refill(s.Area)
	}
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

// Shut reports whether the network, which the person opened to an extension, or
// its work on pages is closed because it could know more than they were told.
func (h *Host) Shut(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := h.have[match.ExtensionKey(name)]
	if k == nil || k.id == 0 || k.Watch || k.opened() {
		return false
	}
	return len(k.access.Sites) > 0 || !k.passes() && (k.Functions == nil || changes(k.Functions))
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
