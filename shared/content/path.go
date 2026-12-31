package content

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Paths of a rule (Rule.Path). "/shop" is that path and all below it, "/shop*"
// every path that begins so. In front of the end "*" is any text up to the next
// slash, and "**" any text with slashes too: "/a/*/b".

// innerStar reports whether a path has a * that is not at its end.
func innerStar(path string) bool { return strings.Contains(strings.TrimRight(path, "*"), "*") }

// pathRegexp is the path as a regular expression, one group for each * and one
// for what is behind; nil: it has no * but at its end.
func pathRegexp(path string) (*regexp.Regexp, error) {
	if !innerStar(path) {
		return nil, nil
	}
	begin := strings.TrimRight(path, "*")
	var b strings.Builder
	b.WriteString(`(?s)\A`)
	for i, text := range StarParts(begin) {
		switch {
		case i%2 == 0:
			b.WriteString(regexp.QuoteMeta(text))
		case text == "**":
			b.WriteString(`(.*?)`)
		default:
			b.WriteString(`([^/]*?)`)
		}
	}
	if begin == path {
		b.WriteString(`(/|\z)`)
	} else {
		b.WriteString(`()`)
	}
	return regexp.Compile(b.String())
}

// StarParts cuts a path at its stars: text, "*" or "**", text and so on. It has
// an odd number of parts, and those at odd places are the stars.
func StarParts(path string) (out []string) {
	for {
		i := strings.IndexByte(path, '*')
		if i < 0 {
			return append(out, path)
		}
		n := 1
		if strings.HasPrefix(path[i:], "**") {
			n = 2
		}
		out = append(out, path[:i], path[i:i+n])
		path = path[i+n:]
	}
}

// hasParts reports whether path begins with these parts (StarParts), and has a
// slash or nothing behind them, or anything if open. It looks at each part once
// for a path: a list from elsewhere must not be able to make this slow.
func hasParts(parts []string, path string, open bool) bool {
	if !strings.HasPrefix(path, parts[0]) {
		return false
	}
	ends := []int{len(parts[0])} // where the parts so far can end, in order
	for i := 1; i < len(parts); i += 2 {
		text := parts[i+1]
		var next []int
		q := 0 // no place for text between those found and this one
	from:
		for _, p := range ends {
			last := len(path)
			if parts[i] == "*" {
				if n := strings.IndexByte(path[p:], '/'); n >= 0 {
					last = p + n
				}
			}
			for q = max(q, p); q <= last; q++ {
				n := strings.Index(path[q:], text)
				if n < 0 {
					break from
				}
				if q += n; q > last {
					break
				}
				next = append(next, q+len(text))
			}
			if parts[i] == "**" {
				break // the first place has all the others
			}
		}
		if ends = next; len(ends) == 0 {
			return false
		}
	}
	return open || slices.ContainsFunc(ends, func(p int) bool { return p == len(path) || path[p] == '/' })
}

// under reports whether the rule's path has this one.
func (r *Rule) under(path string) bool {
	if r.parts != nil {
		return hasParts(r.parts, path, strings.HasSuffix(r.Path, "*"))
	}
	return r.Path == "" || pathUnder(r.Path, path)
}

// cut finds the rule's path at the start of path: where it ends there, and the
// texts that its stars stand for, but for one at the end.
func (r *Rule) cut(path string) (end int, stars [][2]int, ok bool) {
	if r.path == nil {
		from, below := strings.CutSuffix(r.Path, "*")
		return len(from), nil, strings.HasPrefix(path, from) && (below || len(path) == len(from) || path[len(from)] == '/')
	}
	if !r.under(path) { // much faster to tell
		return 0, nil, false
	}
	m := r.path.FindStringSubmatchIndex(path)
	if m == nil {
		return 0, nil, false
	}
	for m = m[2:]; len(m) > 2; m = m[2:] {
		stars = append(stars, [2]int{m[0], m[1]})
	}
	return m[0], stars, true
}

// escapedAt is where byte n of a path is in the same path as it is written,
// where each byte may be a % with two digits.
func escapedAt(written string, n int) int {
	i := 0
	for range n {
		if written[i] == '%' {
			i += 2
		}
		i++
	}
	return i
}

// fill writes a new path, with the texts in place of its stars.
func fill(into string, texts []string) string {
	var b strings.Builder
	for i, text := range StarParts(strings.TrimSuffix(into, "*")) {
		if i%2 == 0 {
			b.WriteString((&url.URL{Path: text}).EscapedPath())
		} else if i/2 < len(texts) {
			b.WriteString(texts[i/2])
		}
	}
	return b.String()
}
