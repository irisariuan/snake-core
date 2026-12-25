package extension

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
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
	// cloudMost is the most bytes of all values in iCloud, as they are in the
	// document: they share one record of 1 MB there. Each counts cloudEach more.
	cloudMost = 512 << 10
	cloudEach = 48
	// Of the values that were taken out the last cloudGone of each storage are
	// remembered, cloudGoneMost bytes of all, for cloudLong. A device that did
	// not hear of one in time brings it back.
	cloudGone     = 250
	cloudGoneMost = 128 << 10
	cloudLong     = 90 * 24 * time.Hour
	// cloudUnused is how long a storage stays that no code asks for.
	cloudUnused = 30 * 24 * time.Hour
	// cloudFar is the year 2200: no clock is taken for later (saw), and nothing
	// that is later than cloudLast counts. Between them is room for ticks.
	cloudFar  = 7258118400000
	cloudLast = cloudFar + 1<<40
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

// saw has later changes be later than t, and reports whether that is new.
func (s *Stores) saw(t int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t <= s.newest || t > cloudFar {
		return false
	}
	s.newest = t
	return true
}

func (s *Stores) seen() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.newest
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
	if p == nil || s.past == nil {
		delete(s.past, area)
		return
	}
	p.last = 0
	for _, t := range p.Times {
		p.last = max(p.last, t)
	}
	s.past[area] = p
	s.newest = max(s.newest, min(p.last, cloudFar), min(p.Cleared, cloudFar))
	for _, m := range p.Marks {
		s.newest = max(s.newest, min(m.Time, cloudFar))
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
	// What of it is too old goes with the next real change (Host.Meet).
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
	sizes, counts, goners := map[string]int{}, map[string]int{}, map[string]int{}
	for _, v := range all {
		name := len(plain(v.name)) + cloudEach
		if v.Value != nil {
			size, wide := len(v.name)+len(*v.Value), name+len(plain(*v.Value))
			if sizes[v.area]+size <= CloudStore && counts[v.area] < valuesMost && total+wide <= cloudMost {
				sizes[v.area] += size
				counts[v.area]++
				total += wide
				continue
			}
			v.Value = nil
			c.Areas[v.area].Values[v.name] = v.CloudValue
		}
		if goners[v.area] >= cloudGone || gone+name > cloudGoneMost || v.Time < now.Add(-cloudLong).UnixMilli() {
			delete(c.Areas[v.area].Values, v.name)
			continue
		}
		goners[v.area]++
		gone += name
	}
	maps.DeleteFunc(c.Areas, func(_ string, a CloudArea) bool {
		return len(a.Values)+len(a.Marks) == 0 && a.Cleared == 0
	})
}

// plain is JSON in which < and & stay one byte.
func plain(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(v) // of what always can be
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// Meet puts the document, nil for none yet, together with the storages here,
// and gives what it is then; upload says that this is another than theirs, by more
// than what is too old: devices do not agree about that to the hour. Only
// what an extension here has an open door to is exchanged: of the rest nothing comes
// and nothing goes, but what the person emptied here is emptied there. asked are
// the areas that any code asks for.
func (h *Host) Meet(theirs []byte, asked map[string]bool) (doc []byte, upload bool, err error) {
	there := Cloud{Format: cloudFormat}
	if len(theirs) > 0 {
		var is struct{ Format int }
		if json.Unmarshal(theirs, &is) == nil && is.Format > cloudFormat {
			return nil, false, errors.New("another device has a newer version of Snake: update Snake on this device")
		}
		if err := json.Unmarshal(theirs, &there); err != nil || there.Format != cloudFormat {
			return nil, false, errors.New("what extensions stored in iCloud cannot be read")
		}
	}
	out, upload := h.meetAll(there, asked)
	return plain(out), upload, nil
}

func (h *Host) meetAll(there Cloud, asked map[string]bool) (out Cloud, upload bool) {
	out = Cloud{cloudFormat, map[string]CloudArea{}}
	h.mu.Lock()
	defer h.mu.Unlock()
	open, asked := map[string]bool{}, maps.Clone(asked)
	if asked == nil {
		asked = map[string]bool{}
	}
	for _, k := range h.have {
		if k.id != 0 {
			for _, area := range k.access.Stores {
				if InCloud(area) {
					open[area], asked[area] = true, true
				}
			}
		}
	}
	for _, area := range h.stores.pasts() {
		if h.emptied(area) > 0 {
			asked[area] = true
		}
	}
	now, before := h.now(), Cloud{cloudFormat, map[string]CloudArea{}}
	did := false
	for area, a := range there.Areas {
		if a = a.sound(); InCloud(area) && (asked[area] || a.newest() > now.Add(-cloudUnused).UnixMilli()) {
			out.Areas[area], before.Areas[area] = a.with(CloudArea{}), a.with(CloudArea{})
			did = h.stores.saw(a.newest()) || did
		}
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
	before.fit(now)
	for area := range open {
		did = h.meet(area, out.Areas[area]) || did
	}
	if did && h.saved != nil {
		h.saved()
	}
	return out, !reflect.DeepEqual(out, before)
}

// emptied is when the person emptied an area in iCloud here, 0 if that is so
// long ago that all devices heard of it or none does.
func (h *Host) emptied(area string) int64 {
	if p := h.stores.pastOf(area); p != nil && p.Cleared > h.now().Add(-cloudUnused).UnixMilli() {
		return p.Cleared
	}
	return 0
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
	was := h.stores.pastOf(area)
	h.put(s)
	if was == nil && a.Cleared > 0 || was != nil && a.Cleared > was.Cleared {
		h.refill(area)
	}
	return true
}

// refill has what comes by itself come again into a storage that was emptied.
// h.mu is held.
func (h *Host) refill(area string) {
	for _, k := range h.have {
		if k.id != 0 && k.access.reads(area) {
			h.refetch(k)
		}
	}
}

// KeepsCloud says that this device takes part in iCloud (Meet). Before Load.
func (h *Host) KeepsCloud() {
	h.stores.mu.Lock()
	defer h.stores.mu.Unlock()
	h.stores.past = map[string]*Past{}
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
