package content

import (
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// rewrite puts the rule's Into in place of its Path at the start of the path of
// u. What is behind it and the query stay as they are written. false: the
// address is another one by now, or stays the same. host is the site that was
// asked.
func (r *Rule) rewrite(u *url.URL, host string) bool {
	path := u.Path
	if path == "" {
		path = "/"
	}
	end, stars, ok := r.cut(path)
	if path[0] != '/' || !ok {
		return false
	}
	written := u.EscapedPath()
	if written == "" {
		written = "/"
	}
	var texts []string
	for _, s := range stars {
		texts = append(texts, written[escapedAt(written, s[0]):escapedAt(written, s[1])])
	}
	rest := written[escapedAt(written, end):]
	if !strings.HasSuffix(r.Path, "*") && len(rest) >= 3 && strings.EqualFold(rest[:3], "%2F") {
		rest = "/" + rest[3:] // the slash behind the old path
	}
	raw := fill(*r.Into, texts) + rest
	if raw == "" {
		raw = "/"
	}
	for strings.HasPrefix(raw, "//") { // which would look like another site
		raw = raw[1:]
	}
	now, err := url.PathUnescape(raw)
	if err != nil || now == path && !r.leaves(host) {
		return false
	}
	if len(stars) > 0 && dots(now) > dots(path) {
		return false // ".." made of parts would lead out of the new path
	}
	u.Path, u.RawPath = now, raw
	return true
}

// dots counts the parts of a path that are "." or "..", also as other systems
// write them.
func dots(path string) (n int) {
	for _, s := range strings.FieldsFunc(path, func(c rune) bool { return c == '/' || c == '\\' }) {
		if s, _, _ = strings.Cut(s, ";"); s == "." || s == ".." {
			n++
		}
	}
	return n
}

// leaves reports whether the rule leads a request to host to another site.
func (r *Rule) leaves(host string) bool { return r.Site != "" && !sameSite(host, r.Site) }

func sameSite(host, name string) bool {
	return strings.EqualFold(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(host, ":443"), ":80"), "."), hostText(name))
}

// begins is how the address u of a request begins: with http:// only where the
// app came without TLS.
func begins(u *url.URL) string {
	if u.Scheme == "http" {
		return "http://"
	}
	return "https://"
}

// hostText is a name or an address as it stands in a web address.
func hostText(name string) string {
	if a, err := netip.ParseAddr(name); err == nil && a.Is6() {
		return "[" + name + "]"
	}
	return name
}

// LeadsTo reports whether one of the rules leads some request to a site to the
// other site to.
func LeadsTo(rules []*Rule, name, to string) bool {
	return slices.ContainsFunc(rules, func(r *Rule) bool {
		return r.Into != nil && r.Covers(name) && r.leaves(name) && sameSite(r.Site, to)
	})
}

// Depart readies the headers of a request to host that the rule leads to
// another site: what lets the app in at host is left out, and what names host
// names the other site, which would take its own forms for a stranger's.
func (r *Rule) Depart(h http.Header, host string) {
	for name, values := range h {
		if strings.EqualFold(name, "Sec-WebSocket-Key") {
			continue // it lets nobody in
		}
		// Browsers have no other place for a login of a WebSocket than among
		// its protocols, as in "bearer, TOKEN".
		protocols := strings.EqualFold(name, "Sec-WebSocket-Protocol")
		if Login(name) || slices.ContainsFunc(values, func(v string) bool {
			return IsLogin(v) || protocols && slices.ContainsFunc(strings.Split(v, ","), func(p string) bool { p = strings.TrimSpace(p); return Login(p) || strings.EqualFold(p, "bearer") })
		}) {
			delete(h, name)
		}
	}
	for _, name := range []string{"Origin", "Referer"} { // of a referrer not the page either
		for i, v := range h[name] {
			if u, err := url.Parse(v); err == nil && sameSite(u.Host, host) {
				u = &url.URL{Scheme: "https", Host: hostText(r.Site)}
				if name == "Referer" {
					u.Path = "/"
				}
				h[name][i] = u.String()
			}
		}
	}
}

// Unasked takes out of a request, whose headers are h, what the app remembers of
// the site it knows by that name: another site could answer that nothing has
// changed since. With other methods it is a guard against overwriting.
func Unasked(method string, h http.Header) {
	if method == http.MethodGet || method == http.MethodHead {
		h.Del("If-Modified-Since")
		h.Del("If-None-Match")
	}
}

// Unkept has an app not keep an answer that came from another site than the
// one it asked. A browser goes by a kept "moved permanently" for weeks, without
// asking again, also once the rule leads elsewhere or is gone.
func Unkept(h http.Header) {
	h.Del("Expires")
	h.Del("Pragma")
	h.Set("Cache-Control", "no-store")
}

// foreign are headers of an answer that an app keeps for the site it asked, for
// longer than this answer: another site has no say in these.
var foreign = []string{"Set-Cookie", "Set-Cookie2", "Strict-Transport-Security", "Alt-Svc", "Clear-Site-Data", "Www-Authenticate",
	"Public-Key-Pins", "Public-Key-Pins-Report-Only", "Expect-Ct", "Nel", "Report-To", "Accept-Ch", "Origin-Agent-Cluster", "Service-Worker-Allowed"}

// Arrive readies the headers of the other site's answer to a request for asked
// at host, which the app reached by scheme. A Location where the rule leads becomes the address that leads
// there, and any other one there says that it is the other site's.
func (r *Rule) Arrive(h http.Header, asked *url.URL, scheme, host string) {
	for _, name := range foreign {
		h.Del(name)
	}
	Unkept(h)
	at := &url.URL{Scheme: "https", Host: hostText(r.Site), Path: asked.Path, RawPath: asked.RawPath, RawQuery: asked.RawQuery}
	for i, v := range h["Location"] {
		u, err := at.Parse(v)
		if err != nil {
			continue
		}
		if u.Scheme == "https" && sameSite(u.Host, r.Site) && !r.Limited() {
			// Texts that the new path does not have cannot be put back.
			back, err := Rule{Path: *r.Into, Into: &r.Path, Site: host}.Compile()
			old := *u
			if err == nil && innerStar(*r.Into) == innerStar(r.Path) && back.rewrite(&old, r.Site) {
				// "**" can end in another place on the way back.
				if there := old; !innerStar(r.Path) || r.rewrite(&there, host) && there.EscapedPath() == u.EscapedPath() {
					old.Scheme, old.Host = scheme, host
					u = &old
				}
			}
		}
		h["Location"][i] = u.String()
	}
}
