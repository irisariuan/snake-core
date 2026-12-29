package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/sitelist"
)

// TakesNothing reports whether a policy names no traffic at all: no app, no
// destination. Its MITM lines count for the connections that no policy takes,
// which go as if it were not there.
func (p *Policy) TakesNothing() bool {
	return !p.AllTraffic && len(p.Apps)+len(p.ExcludeApps)+len(p.Domains)+len(p.ASNs)+len(p.CIDRs)+len(p.Lists) == 0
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

// siteLines are all lines that can have values.
func (c *Config) siteLines() (out []*string) {
	if c.Network != nil { // a device does not use them
		for i := range c.MITM.SiteRules {
			out = append(out, &c.MITM.SiteRules[i])
		}
	}
	for _, p := range c.Policies {
		for i := range p.MITM {
			out = append(out, &p.MITM[i])
		}
		if p.MITMAgreed != nil {
			for i := range p.MITMAgreed.Lines {
				out = append(out, &p.MITMAgreed.Lines[i])
			}
		}
	}
	return out
}

// OldSiteLines is an error when settings from a file, such as a backup, may
// have a line from before its values had quotation marks. It means something
// else now, and nobody but the person can tell which is meant.
func (c *Config) OldSiteLines() error {
	if c.QuotedSites {
		return nil
	}
	var out strings.Builder
	for _, l := range c.siteLines() {
		if now := sitelist.Upgrade(*l); now != *l {
			fmt.Fprintf(&out, "\n  %s\n    from an older version: %s", *l, now)
		}
	}
	if out.Len() > 0 {
		return fmt.Errorf("the settings do not say \"quoted_sites\": true, and these lines can be read in two ways. If the file is from an older version, write each one as shown. Then add \"quoted_sites\": true:%s", out.String())
	}
	return nil
}

// HasMITM reports whether the policy says something about interception.
func (p *Policy) HasMITM() bool { return p.hasLines() || len(p.Content) > 0 }

// hasLines reports whether it has lines for sites, its own or in lists, or may
// get some by itself.
func (p *Policy) hasLines() bool { return len(p.MITM)+len(p.MITMLists) > 0 || p.MITMAuto }

// Intercept is what a policy says about interception.
type Intercept struct {
	Lines   []string      // Config.LinesInUse
	Content []ContentRule // Policy.Content, or that of Policy.MITMAgreed
}

// Intercepts is that of the policies that have some in use here, by the
// policy's id. What counts for the connections led elsewhere alone is under
// Led of it, and has the rest too.
func (c *Config) Intercepts() map[int]Intercept {
	out := map[int]Intercept{}
	for _, p := range c.Policies {
		if !p.HasMITM() || p.MITMHeld && p.MITMAgreed == nil {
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
		if len(own)+len(content) > 0 {
			out[p.ID] = Intercept{own, content}
		}
		if led != nil {
			out[Led(p.ID)] = Intercept{led, content}
		}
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
		if !p.hasLines() || p.MITMHeld {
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
