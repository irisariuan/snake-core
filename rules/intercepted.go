package rules

import (
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/sitelist"
	"github.com/irisariuan/snake-core/shared/suggest"
)

// startIntercepted are the beginnings of a site rule that the list of
// HTTPS interception takes.
var startIntercepted = slices.DeleteFunc(slices.Clone(suggest.Start), func(it Item) bool {
	return !slices.Contains([]string{"**.", "=", "~", "re:", "!"}, it.Text)
})

// checkIntercepted is Check for the sites of HTTPS interception.
func checkIntercepted(text string, o Options) Result {
	raw := strings.Split(text, "\n")
	res := Result{Lines: make([]Line, len(raw))}
	seen := map[string]int{}
	for i, l := range raw {
		l = strings.TrimSuffix(l, "\r")
		lead := len(l) - len(strings.TrimLeft(l, " \t"))
		t := strings.TrimSpace(l)
		ln := Line{Line: i + 1, Kind: Site, Parts: []Part{}}
		read, err := sitelist.Read(t)
		switch {
		case t == "":
			ln.Kind = Blank
		case strings.HasPrefix(t, "#"):
			ln.Kind = Note
			ln.Parts = append(ln.Parts, part(l, lead, len(l), Comment))
		default:
			ln.Parts = append(ln.Parts, siteParts(l, lead)...)
			if err != nil {
				ln.Error = err.Error()
				res.Errors++
			} else if j, ok := seen[read.Pattern.Raw]; ok {
				ln.Warning = "the same rule as line " + strconv.Itoa(j+1)
			} else {
				seen[read.Pattern.Raw] = i
				ln.Warning = read.Warning
			}
			if ln.Warning != "" {
				res.Warnings++
			}
			if ln.Error != "" || ln.Warning != "" {
				ln.Mark = ruleSpan(l, lead, t, false)
			}
		}
		res.Lines[i] = ln
	}
	if o.Cursor >= 0 {
		res.Completion = suggest.Rule{Names: o.Recent.Names, Start: startIntercepted}.Complete(text, o.Cursor)
	}
	return res
}
