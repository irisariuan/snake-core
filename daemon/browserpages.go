package daemon

import (
	"cmp"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/inspect"
)

// What pages load, as the browser's extension tells it once the person has
// switched that on there. It stays in memory, is never in the log, and only
// shows: a page has no say in where a connection goes. The calls about it
// are for this computer's own app, not for those that manage it.

// BrowserPage is what a page loaded since the last report.
type BrowserPage struct {
	Page    string          `json:"page"` // its site, no address
	Servers []BrowserServer `json:"servers"`
}

// BrowserServer is a server that a page asked.
type BrowserServer struct {
	Name  string `json:"name"`
	IP    string `json:"ip,omitempty"` // where the browser found it, if it says
	Count int    `json:"count"`        // requests
	// Error is the browser's word for what went wrong with the last request
	// ("net::ERR_CONNECTION_RESET"), "" when it was answered.
	Error string `json:"error,omitempty"`
}

// BrowserRequest is one request, with its full address.
type BrowserRequest struct {
	Time   int64  `json:"time"` // ms since 1970
	Took   int64  `json:"took"` // ms
	Method string `json:"method"`
	URL    string `json:"url"`
	Kind   string `json:"kind"`
	Page   string `json:"page"`
	Status int    `json:"status"`
	Error  string `json:"error"`
}

// BrowserPages is what an app lists, the page that loaded last first.
type BrowserPages struct {
	Pages []BrowserPageLine `json:"pages"`
	// Full: an extension sends full requests while live traffic is open.
	Full bool `json:"full"`
}

// BrowserPageLine is a page in the list.
type BrowserPageLine struct {
	ID   uint64     `json:"id"`
	Page string     `json:"page"`
	App  config.App `json:"app"`
	Time time.Time  `json:"time"` // when it last loaded something
	// Servers is how many it asked, Failed how many of them did not answer.
	Servers int `json:"servers"`
	Failed  int `json:"failed"`
}

// BrowserPageView is a page with its servers: the page's own first, then
// those that failed.
type BrowserPageView struct {
	BrowserPageLine
	Asked []BrowserAsked `json:"asked"`
}

// BrowserAsked is a server of a page and how the browser's connections to it
// go now.
type BrowserAsked struct {
	BrowserServer
	State    string `json:"state"` // as in BrowserSite, with Text
	Text     string `json:"text"`
	PolicyID int    `json:"policy_id,omitempty"` // 0: none, or a rule for all apps
	Policy   string `json:"policy,omitempty"`
	Rule     string `json:"rule,omitempty"`
	// Why is Snake's own reason for the Error, if the way there failed.
	Why string `json:"why,omitempty"`
}

const (
	pagesKept   = 100
	serversKept = 100 // of a page
	// fullFor is how long BrowserPages.Full stays after such a report.
	fullFor = 10 * time.Minute
	// A request's address and the other words, at most.
	browserAddress = 8 << 10
	browserWord    = 100
)

type browserPages struct {
	mu   sync.Mutex
	list []*keptPage // the one that loaded last at the end
	last uint64
	full map[string]time.Time // by app
	// ids are of the requests put in live traffic.
	ids atomic.Uint64
}

type keptPage struct {
	id      uint64
	page    string
	app     string
	at      time.Time
	servers []*keptServer // the one that was asked last at the end
}

type keptServer struct {
	BrowserServer
	addr netip.Addr
}

func (p *keptPage) line() BrowserPageLine {
	l := BrowserPageLine{ID: p.id, Page: p.page, App: config.App{Path: p.app}, Time: p.at, Servers: len(p.servers)}
	for _, s := range p.servers {
		if s.Error != "" {
			l.Failed++
		}
	}
	return l
}

// cutWord is the start of s.
func cutWord(s string, most int) string {
	if len(s) > most {
		s = strings.ToValidUTF8(s[:most], "")
	}
	return s
}

func (b *browserPages) report(app string, pages []BrowserPage, full bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	maps.DeleteFunc(b.full, func(a string, at time.Time) bool { return a == app || now.Sub(at) >= fullFor })
	if full {
		if b.full == nil {
			b.full = map[string]time.Time{}
		}
		b.full[app] = now
	}
	for _, q := range pages {
		site, ok := readSite(q.Page)
		if !ok {
			continue
		}
		i := slices.IndexFunc(b.list, func(p *keptPage) bool { return p.page == site.name && p.app == app })
		var p *keptPage
		if i >= 0 {
			p = b.list[i]
			b.list = slices.Delete(b.list, i, i+1)
		} else {
			b.last++
			p = &keptPage{id: b.last, page: site.name, app: app}
		}
		for _, s := range q.Servers {
			p.add(s)
		}
		if len(p.servers) == 0 {
			continue
		}
		p.at = now
		b.list = append(b.list, p)
	}
	if n := len(b.list) - pagesKept; n > 0 {
		b.list = slices.Delete(b.list, 0, n)
	}
}

func (p *keptPage) add(s BrowserServer) {
	site, ok := readSite(s.Name)
	if !ok || s.Count <= 0 {
		return
	}
	i := slices.IndexFunc(p.servers, func(k *keptServer) bool { return k.Name == site.name })
	var k *keptServer
	if i >= 0 {
		k = p.servers[i]
		p.servers = slices.Delete(p.servers, i, i+1)
	} else {
		k = &keptServer{BrowserServer: BrowserServer{Name: site.name}, addr: site.addr}
	}
	k.Count += min(s.Count, 1<<20)
	k.Error = cutWord(s.Error, browserWord)
	if a, err := netip.ParseAddr(strings.Trim(s.IP, "[]")); err == nil {
		k.addr = a.Unmap().WithZone("")
		k.IP = k.addr.String()
	}
	p.servers = append(p.servers, k)
	if n := len(p.servers) - serversKept; n > 0 {
		p.servers = slices.Delete(p.servers, 0, n)
	}
}

func (b *browserPages) lines() BrowserPages {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := BrowserPages{Pages: make([]BrowserPageLine, 0, len(b.list))}
	for _, at := range b.full {
		out.Full = out.Full || time.Since(at) < fullFor
	}
	for _, p := range slices.Backward(b.list) {
		out.Pages = append(out.Pages, p.line())
	}
	return out
}

func (b *browserPages) clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.list = nil
}

// find is a page and a copy of its servers, the one asked last first.
func (b *browserPages) find(id uint64) (l BrowserPageLine, servers []keptServer, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	i := slices.IndexFunc(b.list, func(p *keptPage) bool { return p.id == id })
	if i < 0 {
		return l, nil, false
	}
	for _, s := range slices.Backward(b.list[i].servers) {
		servers = append(servers, *s)
	}
	return b.list[i].line(), servers, true
}

// name gives connections to a bare address the name that the browser had for
// it, for the list only. Not where sites of several owners were found at one
// address: a company that carries many, or the browser's proxy.
func (b *browserPages) name(recs []engine.Record) {
	type key struct {
		app  string
		addr netip.Addr
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.list) == 0 || !slices.ContainsFunc(recs, bare) {
		return
	}
	names := map[key]string{}
	for _, p := range b.list {
		for _, s := range p.servers {
			if !s.addr.IsValid() || s.Name == s.addr.String() {
				continue
			}
			k := key{p.app, s.addr}
			if old, ok := names[k]; ok && old != s.Name {
				if old == "" || owner(old) != owner(s.Name) {
					names[k] = ""
					continue
				}
			}
			names[k] = s.Name
		}
	}
	for i := range recs {
		if r := &recs[i]; bare(*r) {
			if to, err := netip.ParseAddrPort(r.Dst); err == nil {
				for _, app := range slices.Concat([]string{r.App.Path}, r.App.Parents, r.App.Owners) {
					if r.Name = names[key{app, to.Addr().Unmap()}]; r.Name != "" {
						break
					}
				}
			}
		}
	}
}

func bare(r engine.Record) bool { return r.Name == "" && !r.Lookup }

// owner is the part of a name that somebody registered.
func owner(name string) string {
	if o, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return o
	}
	return name
}

// browserReport takes what the extension tells, and says whether live traffic
// is open.
func (d *Daemon) browserReport(q BrowserAsk) (live bool) {
	d.pages.report(q.App, q.Pages, q.Full)
	hub := &d.mitmProxy().Hub
	live = hub.Watching() && hub.Content()
	if live && q.Full && len(q.Requests) > 0 {
		d.browserLive(hub, q)
	}
	return live
}

// browserLive puts the browser's requests in live traffic.
func (d *Daemon) browserLive(hub *inspect.Hub, q BrowserAsk) {
	now := time.Now()
	for _, r := range q.Requests[:min(len(q.Requests), browserMore)] {
		if len(r.URL) > browserAddress {
			continue
		}
		u, err := url.Parse(r.URL)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
			continue
		}
		at := time.UnixMilli(r.Time)
		if at.After(now) || now.Sub(at) > time.Hour {
			at = now
		}
		ev := inspect.Event{
			ID: d.pages.ids.Add(1), Time: at, App: config.App{Path: q.App},
			Host: u.Host, Method: cutWord(r.Method, browserWord), Path: u.RequestURI(), Status: r.Status,
			Millis: max(r.Took, 0), Done: true, Error: cutWord(r.Error, browserWord),
			Browser: &inspect.Browser{Kind: cutWord(r.Kind, browserWord)},
		}
		if u.Scheme == "http" {
			ev.Scheme = "http"
		}
		if site, ok := readSite(r.Page); ok {
			ev.Browser.Page = site.name
		}
		hub.Told(ev)
	}
}

// BrowserPage is a page the extension told of, with how its servers go now.
func (d *Daemon) BrowserPage(id uint64) (BrowserPageView, bool) {
	line, servers, ok := d.pages.find(id)
	if !ok {
		return BrowserPageView{}, false
	}
	v := BrowserPageView{BrowserPageLine: line, Asked: make([]BrowserAsked, 0, len(servers))}
	st, recs := d.Status(), d.Records()
	d.pages.name(recs)
	ways := waysOf(st)
	// Not compiled again: apps ask every other second while a page is open.
	dec, ask := d.eng.Rules(), d.ext.Look()
	for _, s := range servers {
		a := BrowserAsked{BrowserServer: s.BrowserServer}
		site, _ := readSite(s.Name)
		to := d.testWith(dec, line.App, site.asked(), site.addr, ask)
		a.State, a.Text = siteWay(ways, to)
		if to.Matched {
			a.PolicyID, a.Policy, a.Rule = to.Policy, to.PolicyName, to.Rule
		}
		if s.Error != "" {
			a.Why = whyFailed(recs, line.App.Path, s)
		}
		v.Asked = append(v.Asked, a)
	}
	rank := func(a BrowserAsked) int {
		switch {
		case a.Name == line.Page:
			return 0
		case a.Error != "":
			return 1
		}
		return 2
	}
	slices.SortStableFunc(v.Asked, func(a, b BrowserAsked) int { return cmp.Compare(rank(a), rank(b)) })
	return v, true
}

// whyFailed is why the browser's last connection to the server failed on the
// way, "" when it did not.
func whyFailed(recs []engine.Record, app string, s keptServer) string {
	for _, r := range slices.Backward(recs) {
		if r.Lookup || r.Abandoned || !madeBy(r, app) {
			continue
		}
		to, err := netip.ParseAddrPort(r.Dst)
		if r.Name == s.Name || r.Name == "" && err == nil && s.addr.IsValid() && to.Addr().Unmap() == s.addr {
			return r.Error
		}
	}
	return ""
}

// madeBy: browsers have other programs of theirs make the connections. app ""
// is one that cannot be told (iOS).
func madeBy(r engine.Record, app string) bool {
	return app == "" || r.App.Path == app || slices.Contains(r.App.Parents, app) || slices.Contains(r.App.Owners, app)
}

func browserPageRoutes(mux *http.ServeMux, d *Daemon) {
	mux.HandleFunc("GET /v1/browser/pages", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, d.pages.lines()) })
	mux.HandleFunc("DELETE /v1/browser/pages", func(w http.ResponseWriter, r *http.Request) {
		d.pages.clear()
		writeJSON(w, d.pages.lines())
	})
	mux.HandleFunc("GET /v1/browser/pages/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		v, ok := d.BrowserPage(id)
		if err != nil || !ok {
			fail(w, http.StatusNotFound, "this page is no longer kept")
			return
		}
		writeJSON(w, v)
	})
}
