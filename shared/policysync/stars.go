package policysync

import (
	"maps"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// Where a "*" or a "**" in the MITM rules of a document means something else to
// an app from before they differed (sitelist.UpgradeStars), its format says so:
// such an app would open more sites. In a document of Format, all are from
// before.

// starsFormat is that of a document with such rules.
const starsFormat = Format + 1

// oneTextFormat is that of a document with rules in version 2.1: an app from before reads
// neither them nor where their MITM rules are.
const oneTextFormat = Format + 2

// namedListsFormat is that of a document with rules in version 2.2 or later, which name
// their rule lists and the apps that they are for. It is the newest.
const namedListsFormat = Format + 3

// starred calls f with the lines of each policy and MITM list that has some.
func (d *Doc) starred(f func(k kind, thing Fields, key string, lines []string)) {
	for k, key := range map[kind]string{policies: "mitm", mitmLists: "lines"} {
		for _, x := range *d.list(k) {
			if l := x.texts(key); slices.ContainsFunc(l, sitelist.NewStars) {
				f(k, x, key, l)
			}
		}
	}
}

// settle gives the document the format that it needs.
func (d *Doc) settle() {
	d.Format = Format
	switch {
	case d.newer(config.IsNewer22):
		d.Format = namedListsFormat
		return
	case d.newer(config.IsNewer):
		d.Format = oneTextFormat
		return
	}
	d.starred(func(kind, Fields, string, []string) { d.Format = starsFormat })
}

// newer: the rules of a policy or of a rule list are in such a version.
func (d *Doc) newer(is func(text string) bool) bool {
	return slices.ContainsFunc(slices.Concat(*d.list(policies), *d.list(lists)), func(x Fields) bool {
		return slices.ContainsFunc([]string{"domains", "mitm"}, func(key string) bool {
			return is(strings.Join(x.texts(key), "\n"))
		})
	})
}

func upgradeStars(x Fields, key string, lines []string) {
	out := make([]any, len(lines))
	for i, l := range lines {
		out[i] = sitelist.UpgradeStars(l)
	}
	x[key] = out
}

// upgraded is the document with such rules as they are written now.
func (d *Doc) upgraded() *Doc {
	if d == nil || d.Format != Format {
		return d
	}
	d = d.clone()
	d.starred(func(_ kind, x Fields, key string, lines []string) { upgradeStars(x, key, lines) })
	return d
}

// upgraded is the state with the same done to what the devices shared last, or
// it would look as if the person had changed these rules here.
func (s State) upgraded() State {
	if s.Held != nil {
		held := make(map[string]Held, len(s.Held))
		for u, h := range s.Held {
			if h.Stars {
				held[u] = h
				continue
			}
			h.Stars = true
			for _, f := range []*Fields{&h.Doc, &h.Local} {
				if l := f.texts("mitm"); slices.ContainsFunc(l, sitelist.NewStars) {
					*f = maps.Clone(*f)
					upgradeStars(*f, "mitm", l)
				}
			}
			held[u] = h
		}
		s.Held = held
	}
	if s.Base == nil || s.Base.Format != Format {
		return s
	}
	base := s.Base.upgraded()
	if s.Local != nil {
		local := s.Local.clone()
		s.Base.starred(func(k kind, x Fields, key string, _ []string) {
			if i := find(*local.list(k), k.key(), x.text(k.key())); i >= 0 {
				mine := (*local.list(k))[i]
				if l := mine.texts(key); len(l) > 0 {
					upgradeStars(mine, key, l)
				}
			}
		})
		s.Local = local
	}
	s.Base = base
	return s
}
