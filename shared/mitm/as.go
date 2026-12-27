package mitm

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/irisariuan/snake-core/shared/content"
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
	content.Unasked(req.Method, out.Header)
	// Else a site takes its own forms for those of a stranger.
	for _, k := range []string{"Origin", "Referer"} {
		moveOrigin(out.Header[k], h.Host, h.As, true)
	}
	return &out
}

// told changes the answer to req to one of the name the app asked for.
func (h relayed) told(resp *http.Response, req *http.Request) {
	if h.As == "" {
		return
	}
	resp.Request = req
	moveOrigin(resp.Header["Location"], h.As, h.Host, h.NoTLS == nil || !h.NoTLS())
	for i, c := range resp.Header["Set-Cookie"] {
		resp.Header["Set-Cookie"][i] = ownCookie(c, h.Host, h.As)
	}
	// The app would keep to these for longer than the rule is there.
	resp.Header.Del("Strict-Transport-Security")
	resp.Header.Del("Alt-Svc")
	content.Unkept(resp.Header)
}

// hostText is a name or an address as it stands in a web address.
func hostText(name string) string {
	if a, err := netip.ParseAddr(name); err == nil && a.Is6() {
		return "[" + name + "]"
	}
	return name
}

// sameHost reports whether host, as in a request, is name on its usual port.
func sameHost(host, name string) bool {
	return strings.EqualFold(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(host, ":443"), ":80"), "."), hostText(name))
}

// moveOrigin makes web addresses at from ones at to, those with https:// only
// if secure.
func moveOrigin(urls []string, from, to string, secure bool) {
	for i, u := range urls {
		end := strings.Index(u, "//")
		if end < 0 {
			continue
		}
		scheme := strings.ToLower(u[:end+2]) // "//": as the request
		if scheme != "//" && scheme != "http://" && (scheme != "https://" || !secure) {
			continue
		}
		rest := u[len(scheme):]
		end = strings.IndexAny(rest, "/?#")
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
