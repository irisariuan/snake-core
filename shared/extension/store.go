package extension

import (
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// Stores are the values that extensions keep, in areas (Wish.Area). Those of
// the Host are what is true and is saved. An engine in another process has a
// copy that its scripts read (mirror).
type Stores struct {
	limits Limits

	mu    sync.Mutex
	areas map[string]*area // none is empty
	size  int              // of all
	// gens has another number for an area each time that something other than
	// a script changed it. What a script wrote with the one before in mind
	// does not count any more.
	gens map[string]uint64
	// past is of areas in iCloud (cloud.go), newest the last time in it, and
	// now the clock. past is nil without iCloud and for a copy.
	past   map[string]*Past
	newest int64
	now    func() time.Time
}

type area struct {
	values map[string]string
	size   int // of names and values
}

const (
	// valuesMost is the most values of an area.
	valuesMost = 10000
	// valueName is the most bytes that the name of a value has.
	valueName = 256
	// CloudStore is the most bytes of a storage in iCloud: all of them share
	// one record there.
	CloudStore = 64 << 10
)

func newStores(limits Limits) *Stores {
	return &Stores{limits: limits, areas: map[string]*area{}, gens: map[string]uint64{}}
}

// room is how many bytes the names and values of an area have at most.
func (l Limits) room(area string) int {
	if InCloud(area) {
		return min(CloudStore, l.Store)
	}
	return l.Store
}

// Write is a change of one value; Value nil takes it out.
type Write struct {
	Area  string
	Name  string
	Value *string
	// gen is what Stores.gens had for the area when the script looked.
	gen uint64
	// aside: it was not done, as the extension only watches (watch.go).
	aside bool
}

func (s *Stores) get(area, name string) (value string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.areas[area]; a != nil {
		value, ok = a.values[name]
	}
	return value, ok
}

func (s *Stores) names(area string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.areas[area]; a != nil {
		return slices.Sorted(maps.Keys(a.values))
	}
	return nil
}

// about tells how much is in an area, and its number in gens.
func (s *Stores) about(area string) (size, count int, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.areas[area]; a != nil {
		size, count = a.size, len(a.values)
	}
	return size, count, s.gens[area]
}

// all is a copy of an area, never nil.
func (s *Stores) all(area string) (map[string]string, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.areas[area]; a != nil {
		return maps.Clone(a.values), s.gens[area]
	}
	return map[string]string{}, s.gens[area]
}

// used are the areas that hold something, sorted.
func (s *Stores) used() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.areas))
}

// apply makes changes that do not come too late, and reports whether anything
// is another now. Areas that a change did not fit in are in full: a copy may
// have it, though.
func (s *Stores) apply(all []Write) (changed bool, full map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range all {
		if w.gen != s.gens[w.Area] {
			continue
		}
		did, fits := s.write(w)
		changed = changed || did
		if !fits {
			if full == nil {
				full = map[string]bool{}
			}
			full[w.Area] = true
		}
	}
	for area := range full {
		s.gens[area]++
	}
	return changed, full
}

func (s *Stores) write(w Write) (changed, fits bool) {
	a := s.areas[w.Area]
	had, is := "", false
	size, count := 0, 0
	if a != nil {
		had, is = a.values[w.Name]
		size, count = a.size, len(a.values)
	}
	if is {
		size -= len(w.Name) + len(had)
		count--
	}
	if w.Value == nil {
		if !is {
			return false, true
		}
		s.touch(w.Area, w.Name)
		s.size -= a.size - size
		if count == 0 {
			delete(s.areas, w.Area)
			return true, true
		}
		delete(a.values, w.Name)
		a.size = size
		return true, true
	}
	if is && had == *w.Value {
		return false, true
	}
	size += len(w.Name) + len(*w.Value)
	before := 0
	if a != nil {
		before = a.size
	}
	if size > s.limits.room(w.Area) || count >= valuesMost || s.size-before+size > s.limits.Stores {
		return false, false
	}
	s.size += size - before
	if a == nil {
		a = &area{values: map[string]string{}}
		s.areas[w.Area] = a
	}
	// Copies: a script's text can be part of a much longer one.
	a.values[strings.Clone(w.Name)] = strings.Clone(*w.Value)
	a.size = size
	s.touch(w.Area, w.Name)
	return true, true
}

// put has values, those that fit, in place of all that an area has.
func (s *Stores) put(area string, values map[string]string, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear(area)
	s.gens[area] = gen
	for _, name := range slices.Sorted(maps.Keys(values)) {
		v := values[name]
		s.write(Write{Area: area, Name: name, Value: &v})
	}
}

// drop forgets an area that no script here reads any more.
func (s *Stores) drop(area string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear(area)
	delete(s.gens, area)
}

func (s *Stores) clear(area string) {
	if a := s.areas[area]; a != nil {
		s.size -= a.size
		delete(s.areas, area)
	}
}
