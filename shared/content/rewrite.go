package content

import (
	"net/url"
	"strings"
)

// rewrite puts the rule's Into in place of its Path at the start of the path of
// u. What is behind it and the query stay as they are written. false: the
// address is another one by now, or stays the same.
func (r *Rule) rewrite(u *url.URL) bool {
	from, below := strings.CutSuffix(r.Path, "*")
	path := u.Path
	if path == "" {
		path = "/"
	}
	if path[0] != '/' || !strings.HasPrefix(path, from) || !below && len(path) > len(from) && path[len(from)] != '/' {
		return false
	}
	rest := u.EscapedPath()
	if rest == "" {
		rest = "/"
	}
	for range len(from) { // each byte of it may be written as %2F
		if rest[0] == '%' {
			rest = rest[2:]
		}
		rest = rest[1:]
	}
	if !below && len(rest) >= 3 && strings.EqualFold(rest[:3], "%2F") {
		rest = "/" + rest[3:] // the slash behind the old path
	}
	into := strings.TrimSuffix(*r.Into, "*")
	raw := (&url.URL{Path: into}).EscapedPath() + rest
	if raw == "" {
		raw = "/"
	}
	for strings.HasPrefix(raw, "//") { // which would look like another site
		raw = raw[1:]
	}
	now, err := url.PathUnescape(raw)
	if err != nil || now == path {
		return false
	}
	u.Path, u.RawPath = now, raw
	return true
}
