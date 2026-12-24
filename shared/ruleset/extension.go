package ruleset

import (
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
)

// Says is what an extension answered about a flow (package extension).
type Says struct {
	Yes   bool
	Block bool
	Word  string
	// Failed: it gave no answer.
	Failed bool
}

// Said holds what extensions said about one flow. Match does not wait for a
// script: it notes which extension it needs to know about, and whoever decides
// asks that one and calls again (Ask). An extension that nobody has asked
// counts as one that failed. A Said is for one goroutine.
type Said struct {
	by    map[string]Says // by match.ExtensionKey
	needs string
}

// Set keeps the answer of an extension.
func (s *Said) Set(name string, a Says) {
	if s.by == nil {
		s.by = map[string]Says{}
	}
	s.by[match.ExtensionKey(name)] = a
}

// Needs is the first extension that Match met since the last call and that has
// no answer here, "" if there was none.
func (s *Said) Needs() string {
	n := s.needs
	s.needs = ""
	return n
}

// of is what the extension said, Failed if that is not known.
func (s *Said) of(name string) Says {
	if s == nil {
		return Says{Failed: true}
	}
	a, ok := s.by[match.ExtensionKey(name)]
	if !ok {
		if s.needs == "" {
			s.needs = name
		}
		return Says{Failed: true}
	}
	return a
}

// extensions is what the extension: rules say about f, None with Unsure if a
// yes of one of them that failed would take f.
func extensions(ds []*Rules, f Flow) (a Answer) {
	if f.NoSteps {
		return Answer{}
	}
	for _, d := range ds {
		for i := range d.set.Extensions {
			p := &d.set.Extensions[i]
			x := f.Extensions.of(p.Value)
			switch {
			case x.Block || x.Failed && p.OnFailBlock:
				if !f.PastDrops {
					return Answer{What: Drop, Rule: d.prefix + p.Raw}
				}
			case x.Failed:
				if a.Unsure == "" {
					a.Unsure = d.prefix + p.Raw
				}
			case a.What == None && (p.Is == "" && x.Yes || p.Is != "" && strings.EqualFold(x.Word, p.Is)):
				a.What, a.Rule = Route, d.prefix+p.Raw
			}
		}
	}
	return a
}

// Extensions are the names of the extensions that the rules ask.
func (d *Rules) Extensions() []string {
	var out []string
	for _, p := range d.set.Extensions {
		out = append(out, p.Value)
	}
	return out
}
