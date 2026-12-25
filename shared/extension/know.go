package extension

import (
	"slices"

	"github.com/irisariuan/snake-core/shared/match"
)

// Party is an extension as Learn sees it.
type Party struct {
	Name      string
	Functions []string
	Open      []Wish // that are open, or would be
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
	for _, p := range all {
		me := match.ExtensionKey(p.Name)
		know[me] = Marks{}
		if slices.Contains(p.Functions, OnConnection) {
			know[me][Mark{KnowsSites, me}] = true
		}
		if slices.Contains(p.Functions, OnRequest) || slices.Contains(p.Functions, OnAnswer) {
			know[me][Mark{KnowsContents, me}] = true
		}
		for _, w := range p.Open {
			switch w.Kind {
			case WishTo:
				sends[way{me, match.ExtensionKey(w.Name)}] = true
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
				grew = areas[a].add(know[me]) || grew
				grew = know[me].add(areas[a]) || grew
			}
		}
		for w := range sends {
			if takes[w] && know[w.to] != nil && know[w.from] != nil {
				grew = know[w.to].add(know[w.from]) || grew
			}
		}
	}
	return know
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
			all = append(all, Party{k.Name, k.Functions, k.openWishes()})
		}
	}
	know := Learn(all, h.marks)
	for key, k := range have {
		k.could = know[key]
	}
}
