package sitelist

import (
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
)

// "*" alone on a line is every site that the policy's own rules name (Named),
// and "**" every site there is. Before, both were every site, and so was
// neither behind a command: UpgradeStars writes lines from then as they are
// written now.

// everywhere is the line for every site there is.
const everywhere = "**"

// isLone reports whether a line is only s, but for a comment.
func isLone(line, s string) bool { return match.StripComment(line) == s }

// UpgradeStars writes a line from before "*" and "**" differed as it is written
// now. A line that is not from then would change its meaning: only the caller
// knows. Any other line stays the same. SnakeKit has it too (SyncStars.swift).
func UpgradeStars(line string) string {
	if !strings.Contains(line, "*") {
		return line
	}
	if isLone(line, All) {
		return strings.Replace(line, All, everywhere, 1)
	}
	p, ok, err := Cut(line)
	if !ok || err != nil || p.Verb == "" {
		return line
	}
	if site, _ := splitPath(p.Where.in(line)); site != everywhere {
		return line
	}
	return line[:p.Where.From] + strings.Replace(p.Where.in(line), everywhere, All, 1) + line[p.Where.To:]
}

// NewStars reports whether a line means something else to an older version,
// which reads "*" and "**" alike.
func NewStars(line string) bool { return UpgradeStars(line) != line }

// Everywhere are the lines for a place that no policy's rules belong to: there
// "*" is every site too.
func Everywhere(lines []string) []string {
	if !HasNamed(lines) {
		return lines
	}
	out := slices.Clone(lines)
	for i, l := range out {
		if isLone(l, All) {
			out[i] = UpgradeStars(l)
		}
	}
	return out
}

// HasNamed reports whether one of the lines is "*".
func HasNamed(lines []string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return isLone(l, All) })
}

// CompileFor is Compile for the lines of a policy whose rules for sites are
// sites (config.Config.NamedSites).
func CompileFor(lines, sites []string) *List {
	if !HasNamed(lines) {
		return Compile(nil, lines)
	}
	return CompileWith(lines, Named(sites))
}

// CompileWith is CompileFor with the rules compiled: several lists can share them.
func CompileWith(lines []string, sites *match.Set) *List {
	l := Compile(nil, lines)
	if !l.shut && HasNamed(lines) {
		l.named = sites
	}
	return l
}

// Named are the sites that a policy's rules name to take them, or to lead them
// elsewhere: not those they block, leave out, or only ask about (if:).
func Named(rules []string) *match.Set {
	s := &match.Set{}
	for _, rule := range match.Lines(rules) {
		if match.IsRoute(rule) {
			if r, err := match.ParseRoute(rule); err == nil {
				for _, a := range r.Branches() {
					if a.Kind == match.ActRoute {
						s.Include = append(s.Include, a.Pattern())
					}
				}
			}
			continue
		}
		p, err := match.Parse(rule)
		if err != nil || p.Drop || p.Kind == match.CIDR || p.Kind == match.ASN || match.IsExtension(rule) {
			continue
		}
		p = p.Plain()
		if p.Negate {
			s.Exclude = append(s.Exclude, p)
		} else {
			s.Include = append(s.Include, p)
		}
	}
	return s
}
