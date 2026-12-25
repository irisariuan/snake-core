package content

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Condition is something that a request or its answer must have: a parameter
// of the address or a header, with any value or with this one.
type Condition struct {
	Name string // of a header in its usual spelling (http.CanonicalHeaderKey)
	// Value is compared exactly, but for *, which is any text. nil: any value.
	Value *string
}

func (c Condition) fits(value string) bool { return c.Value == nil || glob(*c.Value, value) }

// Query is the parameters of an address, decoded.
type Query []struct{ name, value string }

// ParseQuery reads the query of an address, without its ?.
func ParseQuery(query string) (q Query) {
	for query != "" {
		var part string
		part, query, _ = strings.Cut(query, "&")
		if part == "" {
			continue
		}
		name, value, _ := strings.Cut(part, "=")
		q = append(q, struct{ name, value string }{plain(name), plain(value)})
	}
	return q
}

func (c Condition) inQuery(q Query) bool {
	return slices.ContainsFunc(q, func(p struct{ name, value string }) bool { return p.name == c.Name && c.fits(p.value) })
}

// plain decodes a part of a query; one that is written wrong stays as it is.
func plain(s string) string {
	if p, err := url.QueryUnescape(s); err == nil {
		return p
	}
	return s
}

// inHeader reports whether one of the headers with this name fits.
func (c Condition) inHeader(h http.Header) bool {
	for _, v := range h[c.Name] {
		if c.fits(strings.TrimSpace(v)) {
			return true
		}
	}
	return false
}

// glob reports whether s is pattern, in which * is any text.
func glob(pattern, s string) bool {
	first, rest, star := strings.Cut(pattern, "*")
	if !star {
		return s == pattern
	}
	s, ok := strings.CutPrefix(s, first)
	if !ok {
		return false
	}
	for {
		var part string
		if part, rest, star = strings.Cut(rest, "*"); !star {
			return strings.HasSuffix(s, part)
		}
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
}

// has reports whether the request, and the answer if it is known, has all that
// the rule asks for.
func (r *Rule) has(q Request) bool {
	for _, c := range r.Params {
		if !c.inQuery(q.Query) {
			return false
		}
	}
	for _, c := range r.Asked {
		if !c.inHeader(q.Header) {
			return false
		}
	}
	if q.Status != AnyStatus {
		for _, c := range r.Answered {
			if !c.inHeader(q.Answer) {
				return false
			}
		}
	}
	return true
}

// Limited reports whether the rule is only for some of the requests with its
// path, by how they were sent or what the site answered.
func (r *Rule) Limited() bool {
	return len(r.Methods) > 0 || len(r.Params) > 0 || len(r.Asked) > 0 || r.OfAnswer()
}

// OfAnswer reports whether the rule asks for something of the answer: nobody
// knows before whether it applies.
func (r *Rule) OfAnswer() bool { return len(r.Statuses) > 0 || len(r.Answered) > 0 }
