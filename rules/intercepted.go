package rules

import (
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/sitelist"
)

// checkIntercepted is Check for the sites of HTTPS interception.
func checkIntercepted(text string, o Options) Result {
	raw := strings.Split(text, "\n")
	res := Result{Lines: make([]Line, len(raw))}
	seen := map[string]int{}
	var limits sitelist.Limits
	for i, l := range raw {
		l = strings.TrimSuffix(l, "\r")
		lead := len(l) - len(strings.TrimLeft(l, " \t"))
		t := strings.TrimSpace(l)
		ln := Line{Line: i + 1, Kind: Site, Parts: []Part{}}
		read, err := limits.Read(t)
		same := read.Pattern.Raw
		if read.Action != nil {
			same = t
			if err == nil {
				_, err = config.ContentRule{Apps: read.Action.Apps}.AppRules()
			}
		}
		switch {
		case t == "":
			ln.Kind = Blank
		case strings.HasPrefix(t, "#"):
			ln.Kind = Note
			ln.Parts = append(ln.Parts, part(l, lead, len(l), Comment))
		default:
			ln.Parts = append(ln.Parts, interceptParts(l, lead)...)
			if err != nil {
				ln.Error = err.Error()
				res.Errors++
			} else if j, ok := seen[same]; ok {
				ln.Warning = "the same rule as line " + strconv.Itoa(j+1)
			} else {
				seen[same] = i
				ln.Warning = read.Warning
				if a := read.Action; a != nil && a.Rules[0].Run != nil && !o.knows(a.Rules[0].Run.Name) {
					ln.Warning = noExtension(a.Rules[0].Run.Name)
				}
			}
			if ln.Warning != "" {
				res.Warnings++
			}
			if ln.Error != "" || ln.Warning != "" {
				ln.Mark = ruleSpan(l, lead, t, read.Action != nil)
			}
		}
		res.Lines[i] = ln
	}
	if o.Cursor >= 0 {
		res.Completion = sitelist.Complete(text, o.Cursor, o.Recent.Names, true, o.Extensions)
	}
	return res
}

// interceptParts colours a line of the list.
func interceptParts(l string, lead int) []Part {
	p, ok, _ := sitelist.Cut(l)
	if !ok {
		return siteParts(l, lead)
	}
	var out []Part
	if p.Not {
		out = append(out, part(l, lead, lead+1, Negate))
	}
	if p.Head.To > p.Head.From {
		out = append(out, part(l, p.Head.From, p.Head.To, Keyword))
	}
	for _, o := range p.Params {
		out = append(out, part(l, o.Key.From, o.Key.To, Keyword))
		if o.Value.To > o.Value.From {
			out = append(out, part(l, o.Value.From, o.Value.To, Name))
		}
	}
	if p.Tail.To > 0 {
		out = append(out, part(l, p.Tail.From, p.Tail.To, Keyword))
	}
	if p.Where.To > p.Where.From {
		out = append(out, siteParts(l[:p.Where.To], p.Where.From)...)
	}
	if p.HasText {
		out = append(out, part(l, p.Key.From, p.Key.To, Keyword))
	}
	if p.By == "run" && p.Text.To > p.Text.From {
		out = append(out, part(l, p.Text.From, p.Text.To, Name))
	}
	if p.HasTo {
		out = append(out, part(l, p.To.From, p.To.To, Keyword))
	}
	if p.Comment.To > 0 {
		out = append(out, part(l, p.Comment.From, p.Comment.To, Comment))
	}
	slices.SortStableFunc(out, func(a, b Part) int { return a.Start - b.Start })
	return out
}
