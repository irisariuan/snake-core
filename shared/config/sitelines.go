package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// TakesNothing reports whether a policy names no traffic at all: no app, no
// destination. Its MITM lines count for the connections that no policy takes,
// which go as if it were not there.
func (p *Policy) TakesNothing() bool {
	if p.AllTraffic || len(p.Apps)+len(p.ExcludeApps)+len(p.ASNs)+len(p.CIDRs)+len(p.Lists) > 0 {
		return false
	}
	return len(p.Domains) == 0 || IsNewer(hissText(p.Domains)) && !hasRules(hissText(p.Domains), hiss.Connections)
}

// siteLines checks a policy's lines, and leaves the empty ones out.
func siteLines(lines []string) (out []string, err error) {
	var n sitelist.Limits
	return checkedLines(lines, func(line string) (sitelist.Line, error) {
		l, err := n.Read(line)
		return l, checkSiteLine(l, err)
	})
}

func checkedLines(lines []string, read func(string) (sitelist.Line, error)) (out []string, err error) {
	if len(lines) > sitelist.Max {
		return nil, fmt.Errorf("more than %d sites", sitelist.Max)
	}
	for _, line := range lines {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if _, err := read(line); err != nil {
			return nil, fmt.Errorf("%q: %w", line, err)
		}
		out = append(out, line)
	}
	return out, nil
}

// CheckSiteLine checks one of a policy's lines.
func CheckSiteLine(line string) error { return checkSiteLine(sitelist.Read(line)) }

func checkSiteLine(l sitelist.Line, err error) error {
	if err == nil && l.Action != nil {
		_, err = ContentRule{Apps: l.Action.Apps}.AppRules()
	}
	return err
}

// upgradeSiteLines: a file from before the values of lines had quotation marks
// keeps working.
func (c *Config) upgradeSiteLines() {
	if c.QuotedSites {
		return
	}
	for _, l := range c.siteLines() {
		*l = sitelist.Upgrade(*l)
	}
}

// upgradeStars: a file from before "*" and "**" differed keeps working.
func (c *Config) upgradeStars() {
	if c.NamedStars {
		return
	}
	lines := c.siteLines()
	for i := range c.MITMLists {
		l := &c.MITMLists[i]
		for k := range l.Lines {
			lines = append(lines, &l.Lines[k])
		}
	}
	for _, p := range c.Policies {
		if p.RulesHere != nil { // which names lines by their text
			for i := range p.RulesHere.MITM {
				lines = append(lines, &p.RulesHere.MITM[i])
			}
		}
	}
	for _, l := range lines {
		*l = sitelist.UpgradeStars(*l)
	}
	// What waits from an address stays as it is there: it is read as it is
	// written now, and the person still has to say yes.
}

// hasStars reports whether a line would mean something else in a file without
// NamedStars.
func (c *Config) hasStars() bool {
	has := func(lines []string) bool { return slices.ContainsFunc(lines, sitelist.NewStars) }
	return slices.ContainsFunc(c.siteLines(), func(l *string) bool { return sitelist.NewStars(*l) }) ||
		slices.ContainsFunc(c.MITMLists, func(l MITMList) bool { return has(l.Lines) })
}

// siteLines are all lines of version 1 that can have values.
func (c *Config) siteLines() (out []*string) {
	if c.Network != nil { // a device does not use them
		for i := range c.MITM.SiteRules {
			out = append(out, &c.MITM.SiteRules[i])
		}
	}
	for _, p := range c.Policies {
		for i := range p.MITM {
			if IsHiss(p.MITM) {
				break
			}
			out = append(out, &p.MITM[i])
		}
		if p.MITMAgreed != nil && !IsHiss(p.MITMAgreed.Lines) {
			for i := range p.MITMAgreed.Lines {
				out = append(out, &p.MITMAgreed.Lines[i])
			}
		}
	}
	return out
}

// OldSiteLines is an error when settings from a file, such as a backup, may
// have a line from before its values had quotation marks, or before "*" and "**"
// differed. It means something else now, and nobody but the person can tell which
// is meant.
func (c *Config) OldSiteLines() error {
	lines := c.siteLines()
	own := len(lines)
	for i := range c.MITMLists {
		for k := range c.MITMLists[i].Lines {
			lines = append(lines, &c.MITMLists[i].Lines[k])
		}
	}
	var out strings.Builder
	var marks []string
	mark := func(m string) {
		if !slices.Contains(marks, m) {
			marks = append(marks, m)
		}
	}
	for i, l := range lines {
		now := *l
		if !c.QuotedSites && i < own {
			if n := sitelist.Upgrade(now); n != now {
				mark(`"quoted_sites": true`)
				now = n
			}
		}
		if !c.NamedStars && sitelist.NewStars(now) {
			mark(`"named_stars": true`)
			now = sitelist.UpgradeStars(now)
		}
		if now != *l {
			fmt.Fprintf(&out, "\n  %s\n    from an older version: %s", *l, now)
		}
	}
	if len(marks) > 0 {
		all := strings.Join(marks, " and ")
		return fmt.Errorf("the settings do not say %s, and these lines can be read in two ways. If the file is from an older version, write each one as shown. Then add %s:%s", all, all, out.String())
	}
	return nil
}

// HasMITM reports whether the policy says something about interception outside of its
// text and its rule lists: see Config.HasTab.
func (p *Policy) HasMITM() bool { return p.hasLines() || len(p.Content) > 0 }

// hasLines reports whether it has lines for sites, its own or in lists, or may
// get some by itself.
func (p *Policy) hasLines() bool { return len(p.MITM)+len(p.MITMLists) > 0 || p.MITMAuto }

// Intercept is what a policy says about interception.
type Intercept struct {
	Lines   []string      // Config.LinesInUse
	Content []ContentRule // Policy.Content, or that of Policy.MITMAgreed
	Sites   []string      // Config.NamedSites, if a line is "*"

	// Hiss are the texts with the MITM rules of a policy in Hiss (Config.TabTexts), in
	// place of Lines, and Rules what its other rules are, if one of them has a "*".
	// Auto: the sites that a rule leads elsewhere are opened too (Policy.MITMAuto).
	Hiss  []string
	Rules *hiss.Set
	Auto  bool
	// Extensions are those whose names its rules can use.
	Extensions []Extension
}

// Intercepts is that of the policies that have some in use here, by the
// policy's id. What counts for the connections led elsewhere alone is under
// Led of it, and has the rest too.
func (c *Config) Intercepts() map[int]Intercept {
	out := map[int]Intercept{}
	for _, p := range c.Policies {
		if !c.HasTab(p) || p.MITMHeld && p.MITMAgreed == nil {
			continue
		}
		if p.inHiss() {
			if x, ok := c.interceptHiss(p); ok {
				out[p.ID] = x
			}
			continue
		}
		var own, led []string
		content := p.Content
		if p.MITMHeld {
			own, led = c.agreedLines(p)
			content = p.MITMAgreed.Content
		} else {
			own, led = c.SiteLines(p), c.ledLines(p)
		}
		var sites []string
		if sitelist.HasNamed(own) {
			sites = c.NamedSites(p)
		}
		if len(own)+len(content) > 0 {
			out[p.ID] = Intercept{Lines: own, Content: content, Sites: sites}
		}
		if led != nil {
			out[Led(p.ID)] = Intercept{Lines: led, Content: content, Sites: sites}
		}
	}
	return out
}

// NamedSites are the rules for sites that p goes by, its own and those in its
// lists: the sites that "*" stands for in its MITM tab.
func (c *Config) NamedSites(p Policy) []string {
	domains, _, _ := c.Rules(p)
	var out []string
	for _, l := range domains {
		if IsAppSite(l) {
			at, err := AppSiteRule(l)
			if err != nil {
				continue
			}
			l = l[at:]
		}
		out = append(out, l)
	}
	return out
}

// Redirects are the redirect: rules of a policy, those in its rule lists too,
// whether they are used now or not. Such a rule says which site Snake shows,
// with its own certificate, for one on the policy's list (intercept.Request.To):
// where another device made one, the list waits for the person's yes, unless
// they said yes to all (MITM.AcceptIncoming), and what is used meanwhile
// leaves that site out (agreedLines).
func (c *Config) Redirects(p Policy) []string {
	if IsHiss(p.Domains) {
		return c.hissRedirects(p)
	}
	domains, _, _ := c.SavedRules(p)
	return slices.DeleteFunc(domains, func(l string) bool { return !redirects.MatchString(l) })
}

// IsRedirect says whether a line is such a rule.
func IsRedirect(line string) bool { return redirects.MatchString(line) }

// redirects finds every line that match reads as such a rule, for some apps
// too. One line too many only asks the person once more.
var redirects = regexp.MustCompile(`(?i)redirect\s*[:\[]`)

// HoldRedirects has the list of each policy wait that has a redirect: rule
// its state before, by before from the settings was, did not have. Where the
// person agreed to a rule, a change of what else decides whether it counts (an
// exception, the order, the apps of a group) does not ask again: it leads
// nowhere new.
func (c *Config) HoldRedirects(was *Config, before func(Policy) Policy) {
	for i := range c.Policies {
		p := &c.Policies[i]
		if p.MITMHeld || !p.hasLines() && len(c.TabTexts(*p)) == 0 {
			continue
		}
		now := c.Redirects(*p)
		if len(now) == 0 {
			continue
		}
		had := map[string]bool{}
		for _, l := range was.Redirects(before(*p)) {
			had[l] = true
		}
		p.MITMHeld = slices.ContainsFunc(now, func(l string) bool { return !had[l] })
	}
}
