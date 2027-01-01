package extension

import (
	"maps"
	"slices"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

// Party is an extension as Learn sees it.
type Party struct {
	Name      string
	Functions []string
	Open      []Wish // that are open, or would be
	// Declares are the names it adds to the rules.
	Declares []*hiss.Declared
	Watch    bool // it only watches: nothing of it gets to others
}

// Learn says what each of several extensions could come to know, by
// match.ExtensionKey: what it is told itself, and what others that know
// something can put into a storage it reads or send to it. stored are the
// marks of the storages (Host.Marks). The functions are what the extension said it
// has; the Host does not rely on them, and looks at what really happens too.
func Learn(all []Party, stored map[string]Marks) map[string]Marks {
	know := map[string]Marks{}
	areas := map[string]Marks{}
	type way struct{ from, to string }
	sends, takes := map[way]bool{}, map[way]bool{}
	in := map[string][]string{}
	reads := map[string]bool{} // what is in pages, and changes none
	areas[pages] = Marks{}
	areas[pages].add(stored[pages])
	// Whoever changes pages can put into them what it knows, and whoever reads
	// pages finds that there. But the script for connections shares nothing
	// with the one for pages, unless they have a storage or messages.
	apart, silent := map[string]bool{}, map[string]bool{}
	for _, p := range all {
		me := match.ExtensionKey(p.Name)
		know[me], silent[me] = Marks{}, p.Watch
		if slices.Contains(p.Functions, OnConnection) {
			know[me][Mark{KnowsSites, me}] = true
		}
		sites, contents := asksOf(p.Declares)
		if sites {
			know[me][Mark{KnowsSites, me}] = true
		}
		if contents {
			know[me][Mark{KnowsContents, me}], reads[me] = true, true
		}
		if changes(p.Functions) {
			apart[me] = !joined(p.Open)
			in[me] = append(in[me], pages)
			know[me][Mark{KnowsContents, me}] = true
		}
		for _, w := range p.Open {
			switch w.Kind {
			case WishTo:
				sends[way{me, match.ExtensionKey(w.Name)}] = !p.Watch
			case WishFrom:
				takes[way{match.ExtensionKey(w.Name), me}] = true
			case WishStorage, WishShared:
				a := w.Area(p.Name)
				in[me] = append(in[me], a)
				if areas[a] == nil {
					areas[a] = Marks{}
					areas[a].add(stored[a])
				}
			}
		}
	}
	for grew := true; grew; {
		grew = false
		for me, all := range in {
			for _, a := range all {
				k := know[me]
				if a == pages && apart[me] {
					k = without(k, Mark{KnowsSites, me})
				}
				if !silent[me] {
					grew = areas[a].add(k) || grew
				}
				grew = know[me].add(areas[a]) || grew
			}
		}
		for me := range reads {
			grew = know[me].add(areas[pages]) || grew
		}
		for w, does := range sends {
			if does && takes[w] && know[w.to] != nil && know[w.from] != nil {
				grew = know[w.to].add(know[w.from]) || grew
			}
		}
	}
	return know
}

// pages stands for the pages that extensions change, as if they were a
// storage that all of those read and write.
const pages = "pages"

// changes reports whether one with these functions sees and changes pages.
func changes(functions []string) bool {
	return slices.Contains(functions, OnRequest) || slices.Contains(functions, OnAnswer) || slices.Contains(functions, OnWebSocket)
}

// joined reports whether what one script of an extension is told can get to the
// other one. A site can send back what it was sent.
func joined(open []Wish) bool {
	return slices.ContainsFunc(open, func(w Wish) bool {
		return w.Kind == WishStorage || w.Kind == WishShared || w.Kind == WishFrom || w.Kind == WishNetwork
	})
}

// Passes reports whether p could put what it got through a door into the pages
// and requests that it changes.
func (p Party) Passes() bool { return joined(p.Open) && changes(p.Functions) }

func without(all Marks, one Mark) Marks {
	if !all[one] {
		return all
	}
	out := maps.Clone(all)
	delete(out, one)
	return out
}

// Marks are those of all storages.
func (h *Host) Marks() map[string]Marks {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.allMarks()
}

func (h *Host) allMarks() map[string]Marks {
	out := map[string]Marks{}
	for a, m := range h.marks {
		out[a] = Marks{}
		out[a].add(m)
	}
	return out
}

// foresee sets what each could come to know with the doors that are open.
// h.mu is held.
func (h *Host) foresee(have map[string]*known) {
	var all []Party
	for _, k := range have {
		if k.id != 0 {
			all = append(all, Party{k.Name, k.Functions, k.openWishes(), k.declares, k.Watch})
		}
	}
	know := Learn(all, h.marks)
	for key, k := range have {
		k.could = know[key]
	}
}
