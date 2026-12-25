package extension

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
)

// Storages in iCloud. The app carries one document between the devices; all
// of them put it together with their own here, in the same way: of each value
// the newest counts, wherever it was written. Marks travel along, so that
// Snake knows on every device what may be in a storage.

// Cloud is that document.
type Cloud struct {
	Format int                  `json:"format"`
	Areas  map[string]CloudArea `json:"areas"`
}

// CloudArea is a storage in it. Times are milliseconds since 1970, but always
// later than all that the writing device had seen.
type CloudArea struct {
	Values map[string]CloudValue `json:"values,omitempty"`
	// Cleared is when the person emptied it: what is older is gone.
	Cleared int64       `json:"cleared,omitempty"`
	Marks   []CloudMark `json:"marks,omitempty"`
}

// CloudValue is a value; Value nil says that it was taken out.
type CloudValue struct {
	Time  int64   `json:"t"`
	Value *string `json:"v,omitempty"`
}

// CloudMark is a mark that a value written at Time, or before, can have.
type CloudMark struct {
	Mark
	Time int64 `json:"t"`
}

const (
	cloudFormat = 1
	// cloudMost is the most bytes of all storages in iCloud, which share one
	// record of 1 MB there. Each value counts cloudEach more.
	cloudMost = 512 << 10
	cloudEach = 64
	// cloudGone is how many values that were taken out are remembered, and
	// cloudLong for how long: a device that was away longer brings them back.
	cloudGone = 1000
	cloudLong = 90 * 24 * time.Hour
	// cloudUnused is how long a storage stays that no code asks for.
	cloudUnused = 30 * 24 * time.Hour
	// cloudLast is a time that no clock reaches.
	cloudLast = 1 << 50
)

// Past is what is known of the changes of a storage in iCloud.
type Past struct {
	Times   map[string]int64 `json:"times,omitempty"` // also of those taken out
	Cleared int64            `json:"cleared,omitempty"`
	Marks   []CloudMark      `json:"marks,omitempty"`
	// last is the newest of Times, or newer.
	last int64
}

func (p *Past) clone() *Past {
	if p == nil {
		return nil
	}
	return &Past{maps.Clone(p.Times), p.Cleared, slices.Clone(p.Marks), p.last}
}

// tick is the time for a change: later than all others. s.mu is held.
func (s *Stores) tick() int64 {
	s.newest = max(s.now().UnixMilli(), s.newest+1)
	return s.newest
}

// saw has later changes be later than t.
func (s *Stores) saw(t int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newest = max(s.newest, t)
}

// touch notes that a value changed. s.mu is held.
func (s *Stores) touch(area, name string) {
	if s.past == nil || !InCloud(area) {
		return
	}
	p := s.past[area]
	if p == nil {
		p = &Past{}
		s.past[area] = p
	}
	if p.Times == nil {
		p.Times = map[string]int64{}
	}
	p.last = s.tick()
	p.Times[strings.Clone(name)] = p.last
	var is map[string]string
	if a := s.areas[area]; a != nil {
		is = a.values
	}
	if len(p.Times) <= len(is)+2*cloudGone {
		return
	}
	// The oldest of those taken out are forgotten, many at once.
	gone := []string{}
	for name := range p.Times {
		if _, still := is[name]; !still {
			gone = append(gone, name)
		}
	}
	slices.SortFunc(gone, func(x, y string) int { return cmp.Compare(p.Times[x], p.Times[y]) })
	for _, name := range gone[:max(0, len(gone)-cloudGone)] {
		delete(p.Times, name)
	}
}

// setPast has p in place of what is known of area (nil: nothing).
func (s *Stores) setPast(area string, p *Past) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == nil {
		delete(s.past, area)
		return
	}
	p.last = 0
	for _, t := range p.Times {
		p.last = max(p.last, t)
	}
	s.past[area] = p
	s.newest = max(s.newest, p.last, p.Cleared)
	for _, m := range p.Marks {
		s.newest = max(s.newest, m.Time)
	}
}

// pasts are the areas of which something is known.
func (s *Stores) pasts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.past))
}

func (s *Stores) pastOf(area string) *Past {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.past[area].clone()
}

func (s *Stores) lastOf(area string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.past[area]; p != nil {
		return p.last
	}
	return 0
}

// clearedNow is the past of a storage that is emptied now and then has values.
func (s *Stores) clearedNow(values map[string]string, marks []Mark) *Past {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &Past{Cleared: s.tick(), Times: map[string]int64{}}
	t := s.tick()
	for name := range values {
		p.Times[name] = t
	}
	for _, m := range marks {
		p.Marks = append(p.Marks, CloudMark{m, t})
	}
	return p
}

// date gives marks the time of now, as something with them was written.
func (s *Stores) date(area string, marks Marks) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.past == nil || !InCloud(area) {
		return
	}
	if s.past[area] == nil {
		s.past[area] = &Past{}
	}
	t, out := s.tick(), []CloudMark{}
	for _, m := range marks.Sorted() {
		out = append(out, CloudMark{m, t})
	}
	s.past[area].Marks = out
}

// cloudArea is an area here as it is in the document.
func (h *Host) cloudArea(area string) CloudArea {
	values, _ := h.stores.all(area)
	p := h.stores.pastOf(area)
	if p == nil {
		p = &Past{}
	}
	a := CloudArea{Values: map[string]CloudValue{}, Cleared: p.Cleared}
	for name, t := range p.Times {
		if _, is := values[name]; !is {
			a.Values[name] = CloudValue{Time: t}
		}
	}
	for name, v := range values {
		a.Values[name] = CloudValue{max(p.Times[name], p.Cleared+1), &v}
	}
	at := map[Mark]int64{}
	for _, m := range p.Marks {
		at[m.Mark] = m.Time
	}
	for m := range h.marks[area] {
		a.Marks = append(a.Marks, CloudMark{m, max(at[m], p.Cleared+1)})
	}
	return a
}

// sound leaves out what no device of ours writes.
func (a CloudArea) sound() CloudArea {
	out := CloudArea{Values: map[string]CloudValue{}}
	ok := func(t int64) bool { return t > 0 && t < cloudLast }
	if ok(a.Cleared) {
		out.Cleared = a.Cleared
	}
	for name, v := range a.Values {
		if ok(v.Time) && name != "" && len(name) <= valueName && legal(name) && (v.Value == nil || legal(*v.Value)) {
			out.Values[name] = v
		}
	}
	for _, m := range a.Marks {
		if ok(m.Time) && (m.What == KnowsSites || m.What == KnowsContents) && len(m.From) <= valueName && legal(m.From) {
			out.Marks = append(out.Marks, m)
		}
	}
	return out
}

// with puts two states of an area together. The order does not matter.
func (a CloudArea) with(b CloudArea) CloudArea {
	out := CloudArea{Values: map[string]CloudValue{}, Cleared: max(a.Cleared, b.Cleared)}
	marks := map[Mark]int64{}
	for _, one := range []CloudArea{a, b} {
		for name, v := range one.Values {
			if had, is := out.Values[name]; v.Time > out.Cleared && (!is || v.beats(had)) {
				out.Values[name] = v
			}
		}
		for _, m := range one.Marks {
			if m.Time > out.Cleared {
				marks[m.Mark] = max(marks[m.Mark], m.Time)
			}
		}
	}
	for m, t := range marks {
		out.Marks = append(out.Marks, CloudMark{m, t})
	}
	slices.SortFunc(out.Marks, func(x, y CloudMark) int {
		return cmp.Or(cmp.Compare(x.From, y.From), cmp.Compare(x.What, y.What))
	})
	return out
}

func (v CloudValue) beats(o CloudValue) bool {
	switch {
	case v.Time != o.Time:
		return v.Time > o.Time
	case v.Value == nil || o.Value == nil:
		return v.Value == nil && o.Value != nil
	}
	return *v.Value > *o.Value
}

func (a CloudArea) newest() int64 {
	t := a.Cleared
	for _, v := range a.Values {
		t = max(t, v.Time)
	}
	for _, m := range a.Marks {
		t = max(t, m.Time)
	}
	return t
}

// fit takes out the oldest of what finds no room, on every device the same.
func (c *Cloud) fit(now time.Time) {
	type one struct {
		area, name string
		CloudValue
	}
	var all []one
	for area, a := range c.Areas {
		if a.Cleared < now.Add(-cloudLong).UnixMilli() {
			a.Cleared = 0
			c.Areas[area] = a
		}
		for name, v := range a.Values {
			all = append(all, one{area, name, v})
		}
	}
	slices.SortFunc(all, func(x, y one) int {
		return cmp.Or(cmp.Compare(y.Time, x.Time), cmp.Compare(x.area, y.area), cmp.Compare(x.name, y.name))
	})
	total, gone := 0, 0
	sizes, counts := map[string]int{}, map[string]int{}
	for _, v := range all {
		if v.Value != nil {
			size := len(v.name) + len(*v.Value)
			if sizes[v.area]+size <= CloudStore && counts[v.area] < valuesMost && total+size+cloudEach <= cloudMost {
				sizes[v.area] += size
				counts[v.area]++
				total += size + cloudEach
				continue
			}
			v.Value = nil
			c.Areas[v.area].Values[v.name] = v.CloudValue
		}
		if gone++; gone > cloudGone || v.Time < now.Add(-cloudLong).UnixMilli() {
			delete(c.Areas[v.area].Values, v.name)
		}
	}
	maps.DeleteFunc(c.Areas, func(_ string, a CloudArea) bool {
		return len(a.Values)+len(a.Marks) == 0 && a.Cleared == 0
	})
}

// Meet puts the document, nil for none yet, together with the storages here,
// and gives what it is then; upload says that this is another than theirs. Only
// what an extension here has an open door to is exchanged: of the rest nothing comes
// and nothing goes, but what the person emptied here is emptied there. asked are
// the areas that any code asks for.
func (h *Host) Meet(theirs []byte, asked map[string]bool) (doc []byte, upload bool, err error) {
	there, out := Cloud{Format: cloudFormat}, Cloud{cloudFormat, map[string]CloudArea{}}
	if len(theirs) > 0 {
		var is struct{ Format int }
		if json.Unmarshal(theirs, &is) == nil && is.Format > cloudFormat {
			return nil, false, errors.New("another device has a newer version of Snake: update Snake on this device")
		}
		if err := json.Unmarshal(theirs, &there); err != nil || there.Format != cloudFormat {
			return nil, false, errors.New("what extensions stored in iCloud cannot be read")
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	open := map[string]bool{}
	for _, k := range h.have {
		if k.id != 0 {
			for _, area := range k.access.Stores {
				if InCloud(area) {
					open[area] = true
				}
			}
		}
	}
	now := h.now()
	for area, a := range there.Areas {
		if a = a.sound(); InCloud(area) && (asked[area] || a.newest() > now.Add(-cloudUnused).UnixMilli()) {
			out.Areas[area] = a.with(CloudArea{})
		}
	}
	for _, a := range out.Areas {
		h.stores.saw(a.newest())
	}
	for area := range asked {
		if !InCloud(area) {
			continue
		}
		mine := h.cloudArea(area)
		if !open[area] {
			mine = CloudArea{Cleared: mine.Cleared}
		}
		out.Areas[area] = out.Areas[area].with(mine)
	}
	out.fit(now)
	did := false
	for area := range open {
		did = h.meet(area, out.Areas[area]) || did
	}
	if did && h.saved != nil {
		h.saved()
	}
	before, err := json.Marshal(there)
	if err != nil {
		return nil, false, err
	}
	doc, err = json.Marshal(out)
	return doc, string(doc) != string(before) && len(out.Areas)+len(there.Areas) > 0, err
}

// meet has an area here be as it is in the document. h.mu is held.
func (h *Host) meet(area string, a CloudArea) (did bool) {
	s := Saved{Area: area, Values: map[string]string{}, Past: &Past{Times: map[string]int64{}, Cleared: a.Cleared, Marks: a.Marks}}
	for name, v := range a.Values {
		s.Past.Times[name] = v.Time
		if v.Value != nil {
			s.Values[name] = *v.Value
		}
	}
	marks := Marks{}
	for _, m := range a.Marks {
		s.Marks = append(s.Marks, m.Mark)
		marks[m.Mark] = true
	}
	values, _ := h.stores.all(area)
	if maps.Equal(values, s.Values) {
		// Nothing that a script wrote meanwhile is to be lost for this.
		was := h.stores.pastOf(area)
		if was == nil {
			was = &Past{}
		}
		if !maps.Equal(marks, h.marks[area]) {
			did = true
			h.setMarks(area, s.Marks)
		}
		h.stores.setPast(area, s.Past)
		return did || was.Cleared != a.Cleared || !maps.Equal(was.Times, s.Past.Times)
	}
	h.put(s)
	return true
}

// Asks are the storages that extensions ask for.
func Asks(all []Source) map[string]bool {
	areas := map[string]bool{}
	for _, s := range all {
		wishes, _ := Wishes(s.Code)
		for _, w := range wishes {
			if a := w.Area(s.Name); a != "" {
				areas[a] = true
			}
		}
	}
	return areas
}
