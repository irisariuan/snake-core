package mitm

import (
	"net/http"
	"net/netip"
	"strings"
)

// A site reached under another name (HTTP.As): a redirect: rule leads the
// app's connection there, and the server knows only its own name. Requests
// are for that name, and what an answer says about it is told to the app as
// about the name it asked for. Contents are not looked into: a page that
// names the other site leads there.

// asked returns a request as the site is to get it. req stays as it is.
func (h relayed) asked(req *http.Request) *http.Request {
	if h.As == "" {
		return req
	}
	out := *req
	out.Header = req.Header.Clone()
	host := out.Host
	if host == "" {
		host = out.URL.Host
	}
	if sameHost(host, h.Host) {
		out.Host = hostText(h.As)
	}
	// Else a site takes its own forms for those of a stranger.
	for _, k := range []string{"Origin", "Referer"} {
		moveOrigin(out.Header[k], h.Host, h.As)
	}
	return &out
}

// told changes the answer to req to one of the name the app asked for.
func (h relayed) told(resp *http.Response, req *http.Request) {
	if h.As == "" {
		return
	}
	resp.Request = req
	h.stay(resp)
	moveOrigin(resp.Header["Location"], h.As, h.Host)
	for i, c := range resp.Header["Set-Cookie"] {
		resp.Header["Set-Cookie"][i] = ownCookie(c, h.Host, h.As)
	}
	// The app would keep to these for longer than the rule is there.
	resp.Header.Del("Strict-Transport-Security")
	resp.Header.Del("Alt-Svc")
}

// stay keeps the app at the name it asked for where the site only sends it on
// from example.com to www.example.com, or back: that one is what the name
// leads to, and the app asks once more on a new connection (HTTP.Moved).
func (h relayed) stay(resp *http.Response) {
	to, other := resp.Header["Location"], sibling(h.As)
	if h.Moved == nil || other == "" || len(to) != 1 || resp.StatusCode < 301 || resp.StatusCode > 308 {
		return
	}
	here := []string{to[0]}
	if moveOrigin(here, other, h.Host); here[0] == to[0] || !h.Moved(other) {
		return
	}
	resp.Header["Location"] = here
	// It leads to itself: kept, it would do so for ever.
	switch resp.StatusCode {
	case http.StatusMovedPermanently:
		resp.StatusCode = http.StatusFound
	case http.StatusPermanentRedirect:
		resp.StatusCode = http.StatusTemporaryRedirect
	}
	resp.Status = "" // written anew
	for _, k := range []string{"Expires", "Age", "Etag", "Last-Modified", "Cdn-Cache-Control"} {
		resp.Header.Del(k)
	}
	resp.Header.Set("Cache-Control", "no-store")
	h.end()
}

// sibling is a site's other name, with www. or without; "": none.
func sibling(name string) string {
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	if rest, ok := strings.CutPrefix(strings.ToLower(name), "www."); ok {
		if !strings.Contains(rest, ".") {
			return ""
		}
		return rest
	}
	return "www." + name
}

// hostText is a name or an address as it stands in a web address.
func hostText(name string) string {
	if a, err := netip.ParseAddr(name); err == nil && a.Is6() {
		return "[" + name + "]"
	}
	return name
}

// sameHost reports whether host, as in a request, is name on port 443.
func sameHost(host, name string) bool {
	return strings.EqualFold(strings.TrimSuffix(strings.TrimSuffix(host, ":443"), "."), hostText(name))
}

// moveOrigin makes web addresses at from ones at to.
func moveOrigin(urls []string, from, to string) {
	for i, u := range urls {
		scheme := "https://"
		if strings.HasPrefix(u, "//") {
			scheme = "//" // as the request
		}
		if len(u) < len(scheme) || !strings.EqualFold(u[:len(scheme)], scheme) {
			continue
		}
		rest := u[len(scheme):]
		end := strings.IndexAny(rest, "/?#")
		if end < 0 {
			end = len(rest)
		}
		if sameHost(rest[:end], from) {
			urls[i] = scheme + hostText(to) + rest[end:]
		}
	}
}

// ownCookie is a Set-Cookie line that the app takes from host: one for the
// domain of as alone would be refused, and is for host then.
func ownCookie(line, host, as string) string {
	parts := strings.Split(line, ";")
	kept := parts[:1]
	for _, p := range parts[1:] {
		k, v, _ := strings.Cut(p, "=")
		if strings.EqualFold(strings.TrimSpace(k), "domain") {
			d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "."))
			if within(as, d) && !within(host, d) {
				continue
			}
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, ";")
}

func within(name, domain string) bool {
	name = strings.ToLower(name)
	return name == domain || domain != "" && strings.HasSuffix(name, "."+domain)
}
