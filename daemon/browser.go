package daemon

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// What Snake's browser extension may ask, all through one call:
//
//	POST /v1/browser  BrowserAsk -> BrowserView
//
// The extension never talks to the API itself. What starts the message on
// its way (package browserlink for Chrome and Firefox, the extension inside
// the app for Safari) passes it to this call and to no other, so nothing
// else can be reached from a browser: not the settings, no key and no
// activity. A device that manages this one cannot call it either (controlled).
//
// What the extension may tell is in browserpages.go.

// BrowserAsk is one message of the extension.
type BrowserAsk struct {
	// Do is site (say how Site goes), add (Site to Policy), undo, pause or
	// resume. Each is answered with the view after it. report (Pages and
	// Requests) is answered with Live only.
	Do string `json:"do"`
	// Site is the name or address of the page's server, "" for a page
	// without one (a new tab).
	Site string `json:"site"`
	// More are other servers of the page, to be added with it.
	More    []string `json:"more"`
	Policy  int      `json:"policy"`
	Undo    string   `json:"undo"`
	Minutes int      `json:"minutes"` // of pause; 0: until resumed
	// Pages is what pages loaded since the last report, and Requests the same
	// one by one, which are only sent and taken while live traffic is open.
	// Full: the person lets the extension send them.
	Pages    []BrowserPage    `json:"pages"`
	Requests []BrowserRequest `json:"requests"`
	Full     bool             `json:"full"`
	// App is the browser's program. It is not the extension's to say: the
	// one that passes the message on fills it in.
	App string `json:"app"`
}

// BrowserView is what the extension shows.
type BrowserView struct {
	Paused  *PauseStatus `json:"paused,omitempty"`
	Offline bool         `json:"offline,omitempty"`
	Site    *BrowserSite `json:"site,omitempty"`
	// Added is what an add did.
	Added *BrowserAdded `json:"added,omitempty"`
	// Pages: this Snake takes reports. The extension updates on its own, so
	// it can be newer than Snake, and then does not offer them.
	Pages bool `json:"pages,omitempty"`
	// Live answers a report: live traffic is open, Requests are taken.
	Live bool `json:"live,omitempty"`
}

// BrowserSite is how the browser's connections to a site go.
type BrowserSite struct {
	Name string `json:"name"`
	// State is one of the Way states and Text its phrase (way.go).
	State string `json:"state"`
	Text  string `json:"text"`
	// Policy and Rule decided it; absent when none did.
	Policy string `json:"policy,omitempty"`
	Rule   string `json:"rule,omitempty"`
	// Add are the policies that the site can be added to, as Adds.
	Add  []BrowserPolicy `json:"add"`
	Adds string          `json:"adds"`
}

// BrowserPolicy is a policy to choose, with how its connections go now.
type BrowserPolicy struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
	Text  string `json:"text"`
}

// BrowserAdded says what was added. Undo is what an undo names it by.
type BrowserAdded struct {
	Undo   string   `json:"undo"`
	Policy string   `json:"policy"`
	Sites  []string `json:"sites"`
	// Left are the servers of More that were not added: they are blocked, or
	// the chosen policy would not be the one that takes them.
	Left []string `json:"left,omitempty"`
}

// browserMore bounds BrowserAsk.More: a page may load from hundreds.
const browserMore = 200

// browserUndos is how many adds can be taken back.
const browserUndos = 20

// browserAdds remembers what the extension added, so that an undo takes
// away that and nothing else.
type browserAdds struct {
	mu   sync.Mutex
	list []browserAdd
}

type browserAdd struct {
	id     string
	policy int
	lines  []siteLine
}

func (b *browserAdds) keep(a browserAdd) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.list = append(b.list, a)
	if n := len(b.list) - browserUndos; n > 0 {
		b.list = slices.Delete(b.list, 0, n)
	}
}

func (b *browserAdds) find(id string) (browserAdd, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	i := slices.IndexFunc(b.list, func(a browserAdd) bool { return a.id == id })
	if i < 0 {
		return browserAdd{}, false
	}
	return b.list[i], true
}

func (b *browserAdds) forget(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.list = slices.DeleteFunc(b.list, func(a browserAdd) bool { return a.id == id })
}

func browserRoutes(mux *http.ServeMux, d *Daemon) {
	mux.HandleFunc("POST /v1/browser", func(w http.ResponseWriter, r *http.Request) {
		var q BrowserAsk
		if !readUpTo(w, r, 1<<18, &q) {
			return
		}
		v, err := d.Browser(q)
		switch {
		case errors.Is(err, errBrowserGone):
			fail(w, http.StatusConflict, err.Error())
		case err != nil:
			fail(w, http.StatusBadRequest, err.Error())
		default:
			writeJSON(w, v)
		}
	})
	browserPageRoutes(mux, d)
}

// errBrowserGone: what the extension shows is not how it is any more.
var errBrowserGone = errors.New("this has changed in the meantime")

// Browser does what the extension asks.
func (d *Daemon) Browser(q BrowserAsk) (BrowserView, error) {
	if q.Do == "report" {
		return BrowserView{Live: d.browserReport(q)}, nil
	}
	var site siteLine
	if q.Site != "" {
		var ok bool
		if site, ok = readSite(q.Site); !ok {
			return BrowserView{}, errors.New("this is not a site")
		}
	}
	app := config.App{Path: q.App}
	var added *BrowserAdded
	switch q.Do {
	case "site":
	case "add":
		var err error
		if added, err = d.browserAdd(app, q.Policy, site, q.More); err != nil {
			return BrowserView{}, err
		}
	case "undo":
		if err := d.browserUndo(q.Undo); err != nil {
			return BrowserView{}, err
		}
	case "pause":
		if q.Minutes < 0 || q.Minutes > 24*60 {
			return BrowserView{}, errors.New("a pause lasts up to a day")
		}
		d.Pause(time.Duration(q.Minutes) * time.Minute)
	case "resume":
		d.Resume()
	default:
		return BrowserView{}, errors.New("this Snake does not know what the extension asks")
	}
	st := d.Status()
	v := BrowserView{Paused: st.Paused, Offline: st.Offline, Added: added, Pages: true}
	if site.name == "" {
		return v, nil
	}
	dec, err := d.Test(app, site.asked(), site.addr)
	if err != nil {
		return BrowserView{}, err
	}
	v.Site = browserSite(d.Config(), st, site, dec)
	return v, nil
}

// placeOf is the key of the saved router whose network this is, "" away.
func placeOf(h HomeStatus) string {
	if h.State == HomeAt {
		return h.Key
	}
	return ""
}

func waysOf(st Status) map[int]PolicyWay {
	ways := map[int]PolicyWay{}
	for _, w := range st.Policies {
		ways[w.ID] = w
	}
	return ways
}

// siteWay is how connections with such a verdict go now. Without a text
// Snake is paused, or its settings changed just now.
func siteWay(ways map[int]PolicyWay, dec decide.Verdict) (state, text string) {
	switch way, known := ways[dec.Policy]; {
	case dec.Action == config.ActionBlock:
		return WayBlock, "Blocked"
	case dec.RouterDecides:
		return WayRouter, routerText(dec.Place, "")
	case !dec.Matched || dec.Action == config.ActionDirect:
		return WayDirect, "Not tunnelled"
	case known && way.State != WayPaused:
		return way.State, way.Text
	}
	return WayPaused, ""
}

func browserSite(cfg *config.Config, st Status, site siteLine, dec decide.Verdict) *BrowserSite {
	ways := waysOf(st)
	s := &BrowserSite{Name: site.name, Adds: site.whole().name, Add: []BrowserPolicy{}}
	if dec.Matched {
		s.Policy, s.Rule = dec.PolicyName, dec.Rule
	}
	s.State, s.Text = siteWay(ways, dec)
	prof, _ := cfg.ProfileAt(placeOf(st.Home))
	for _, i := range usesOf(cfg, prof, site, dec) {
		p := cfg.Policies[i]
		s.Add = append(s.Add, BrowserPolicy{ID: p.ID, Name: p.Name, State: ways[p.ID].State, Text: ways[p.ID].Text})
	}
	return s
}

func (d *Daemon) browserAdd(app config.App, id int, site siteLine, more []string) (*BrowserAdded, error) {
	if site.name == "" {
		return nil, errors.New("this is not a site")
	}
	if len(more) > browserMore {
		return nil, errors.New("these are too many servers at once")
	}
	dec, err := d.Test(app, site.asked(), site.addr)
	if err != nil {
		return nil, err
	}
	out := &BrowserAdded{Undo: rand.Text()}
	lines, now := []siteLine{site.whole()}, []decide.Verdict{dec}
	for _, m := range more {
		l, ok := readSite(m)
		if !ok || covered(lines, l) {
			continue
		}
		v, err := d.Test(app, l.asked(), l.addr)
		// A server that a policy blocks must not come back because a page
		// loads from it.
		if err != nil || v.Matched && v.Action == config.ActionBlock {
			out.Left = append(out.Left, l.name)
			continue
		}
		if v.Matched && v.Policy == id {
			continue // it goes that way already
		}
		lines, now = append(lines, l), append(now, v)
	}
	_, err = d.changeConfig(func() (*config.Config, error) {
		cfg, at, err := d.editable()
		if err != nil {
			return nil, err
		}
		prof, _ := cfg.ProfileAt(at)
		i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == id })
		if i < 0 || !slices.Contains(usesOf(cfg, prof, site, dec), i) {
			return nil, errBrowserGone
		}
		p := &cfg.Policies[i]
		out.Policy = p.Name
		kept := lines[:0:0]
		for n, l := range lines {
			if n > 0 && !slices.Contains(usesOf(cfg, prof, l, now[n]), i) {
				out.Left = append(out.Left, l.name)
				continue
			}
			kept = append(kept, l)
			out.Sites = append(out.Sites, l.name)
			if l.addr.IsValid() {
				p.CIDRs = append(p.CIDRs, l.cidr())
			} else {
				p.Domains = append(p.Domains, l.name)
			}
		}
		lines = kept
		return cfg, nil
	})
	if err != nil {
		return nil, err
	}
	d.browser.keep(browserAdd{id: out.Undo, policy: id, lines: lines})
	return out, nil
}

func (d *Daemon) browserUndo(id string) error {
	a, ok := d.browser.find(id)
	if !ok {
		return errBrowserGone
	}
	_, err := d.changeConfig(func() (*config.Config, error) {
		cfg, _, err := d.editable()
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == a.policy })
		if i < 0 {
			return nil, nil // it went with its policy
		}
		p := &cfg.Policies[i]
		for _, l := range a.lines {
			if l.addr.IsValid() {
				p.CIDRs = dropLast(p.CIDRs, l.cidr())
			} else {
				p.Domains = dropLast(p.Domains, l.name)
			}
		}
		return cfg, nil
	})
	if err == nil {
		d.browser.forget(id)
	}
	return err
}

func dropLast(lines []string, line string) []string {
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i] == line {
			return slices.Delete(lines, i, i+1)
		}
	}
	return lines
}

// editable is a copy of the settings saved last, to change in changeConfig
// (the running ones are read without a lock), and the key of the saved
// router whose network this is.
func (d *Daemon) editable() (*config.Config, string, error) {
	d.mu.Lock()
	cur, at := d.latestLocked(), placeOf(d.home)
	d.mu.Unlock()
	b, err := json.Marshal(cur)
	if err != nil {
		return nil, "", err
	}
	cfg := config.Default()
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, "", err
	}
	return cfg, at, nil
}

// siteLine is a site as the rule for it: a name, or an address (addr).
type siteLine struct {
	name string
	addr netip.Addr
}

// readSite reads the host of a page's address, which the browser has in
// ASCII.
func readSite(s string) (siteLine, bool) {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		a = a.Unmap().WithZone("")
		return siteLine{name: a.String(), addr: a}, true
	}
	name, err := idna.Lookup.ToASCII(s)
	if err != nil {
		// Names with _ are no host names, but servers have them.
		name = strings.ToLower(s)
	}
	if name == "" || len(name) > 253 || strings.HasPrefix(name, ".") || strings.Contains(name, "..") ||
		strings.ContainsFunc(name, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_')
		}) {
		return siteLine{}, false
	}
	return siteLine{name: name}, true
}

func (l siteLine) asked() string {
	if l.addr.IsValid() {
		return ""
	}
	return l.name
}

func (l siteLine) cidr() string { return netip.PrefixFrom(l.addr, l.addr.BitLen()).String() }

// addable: a name without a dot would be a whole top-level domain.
func (l siteLine) addable() bool { return l.addr.IsValid() || strings.Contains(l.name, ".") }

// whole is the site without "www.", which is the same site to people. Not
// where the rest is no site but what others have theirs under (www.gov.uk).
func (l siteLine) whole() siteLine {
	if rest, ok := strings.CutPrefix(l.name, "www."); ok && strings.Contains(rest, ".") {
		if suffix, _ := publicsuffix.PublicSuffix(rest); suffix != rest {
			l.name = rest
		}
	}
	return l
}

func covered(lines []siteLine, l siteLine) bool {
	return slices.ContainsFunc(lines, func(x siteLine) bool {
		if x.addr.IsValid() || l.addr.IsValid() {
			return x.addr == l.addr
		}
		return covers(x.name, l.name)
	})
}

// usesOf are the places of the policies that a site can be added to, so that
// they take it, and only it more. It is what the apps offer in Activity
// (RuleUse in snake-app): not
//   - those after the one that takes it now: they are not asked;
//   - those that are off;
//   - those that leave it out: an exception wins over a rule;
//   - those for whole apps, or with exceptions and commands only: one site
//     would change what they are for;
//   - those that take all traffic, or belong to a router.
func usesOf(cfg *config.Config, prof *config.Profile, site siteLine, now decide.Verdict) (out []int) {
	if !site.addable() || now.Matched && now.Policy == 0 {
		return nil
	}
	line := site.whole()
	for i, p := range cfg.Policies {
		if p.ID == now.Policy && now.Matched {
			break
		}
		if !cfg.On(p, prof) {
			continue
		}
		if config.IsHiss(p.Domains) {
			continue // a site is not added to such rules from here yet
		}
		left := leavesOut(cfg, p, site) || leavesOut(cfg, p, line)
		plain := len(p.Apps) == 0 && len(p.ExcludeApps) == 0
		if plain && !left && takes(p, line) {
			break // the running settings do not have it yet
		}
		if p.From != nil || p.AllTraffic || left || !plain || !takesSites(p) {
			continue
		}
		out = append(out, i)
	}
	return out
}

// takesSites: it has a rule that takes a site or address.
func takesSites(p config.Policy) bool {
	return len(p.ASNs) > 0 || len(p.Lists) > 0 || len(p.CIDRs) > 0 || slices.ContainsFunc(p.Domains, plainName)
}

// takes: one of its plain rules says that it takes this.
func takes(p config.Policy, l siteLine) bool {
	if l.addr.IsValid() {
		return slices.ContainsFunc(p.CIDRs, func(c string) bool { return inRange(c, l.addr) })
	}
	return slices.ContainsFunc(p.Domains, func(r string) bool { return plainName(r) && covers(r, l.name) })
}

// leavesOut: the policy, or a list it uses, leaves the site out, or may: an
// exception that is no plain name or address is not read, and counts too.
func leavesOut(cfg *config.Config, p config.Policy, l siteLine) bool {
	domains, _, _ := cfg.SavedRules(p)
	return slices.ContainsFunc(domains, func(r string) bool {
		out, ok := strings.CutPrefix(strings.TrimSpace(r), "!")
		if !ok {
			return false
		}
		out = strings.TrimSpace(out)
		if _, nets, err := ruleset.SplitExcluded([]string{"!" + out}); err == nil && len(nets) > 0 {
			return l.addr.IsValid() && slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(l.addr) })
		}
		return !plainName(out) || !l.addr.IsValid() && covers(out, l.name)
	})
}

func inRange(cidr string, a netip.Addr) bool {
	if n, err := netip.ParsePrefix(cidr); err == nil {
		return n.Contains(a)
	}
	b, err := netip.ParseAddr(cidr)
	return err == nil && b.Unmap() == a
}

// plainName: "example.com", a name and nothing else.
func plainName(rule string) bool {
	return strings.Contains(rule, ".") && !strings.ContainsAny(rule, " :;*?^$|()[]{}!/\\,=+\"'<>")
}

// covers: a name stands for the names under it too.
func covers(rule, name string) bool {
	rule = strings.ToLower(strings.TrimSuffix(rule, "."))
	return name == rule || strings.HasSuffix(name, "."+rule)
}
