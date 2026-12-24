package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/sitelist"
)

// MITM is HTTPS interception: Snake answers this device's connections to
// the listed sites itself, with certificates of an authority that only
// this device has and has to trust, and opens its own connections to the
// sites, with their names hidden (Encrypted Client Hello) where the site
// can do that, unless ECHAsSent. The settings are the router's (its "mitm"), as far as they
// make sense on one device. Connections of devices that this computer
// serves are never intercepted.
type MITM struct {
	On bool `json:"on,omitempty"`
	// Domains are the sites: a name covers its subdomains too, "*" is
	// every site, and "!name" is never intercepted, whatever else is
	// listed. The order means nothing.
	Domains []string `json:"domains,omitempty"`
	// SiteRules are the sites when the list needs more than Domains can
	// say: lines of the rule format, as package shared/sitelist reads them.
	// A line can also say what is done with the site's traffic, which comes
	// after Rules.
	// Validation moves the whole list to the one of the two that it fits.
	SiteRules []string `json:"site_rules,omitempty"`
	// ECHAsSent leaves the site's name readable on the way there, as the
	// program sent it. Without it Snake hides the name (ECH) where the
	// site can do that. It says nothing about which sites are opened.
	ECHAsSent bool `json:"ech_as_sent,omitempty"`
	// ECHOnly intercepts only sites whose name can be hidden, and always
	// hides it: a choice of before ECHAsSent, which apps only take back.
	ECHOnly bool `json:"ech_only,omitempty"`
	// OpenECH intercepts the listed sites also where the app hides their
	// names itself (Encrypted Client Hello): the keys for that are left out
	// of the answers to lookups. Snake then hides the name on its own
	// connection. Where it cannot intercept one after all, it closes the
	// connection, and the app is given the keys again. Not covered: for up to
	// three minutes after interception is paused or turned off, an app may
	// still show the name.
	//
	// An app that looks names up itself, encrypted, has the keys. Snake turns
	// them down and offers its own: once that is used, it can read which site
	// it is. It hides the name of a site that is not listed again, and leaves
	// that connection the app's. This is done for apps that have accepted the
	// certificate at some site since Snake began, not where the app of a
	// connection is unknown (iOS). An experiment, off by default.
	OpenECH bool `json:"open_ech,omitempty"`
	// BlockRefused refuses the connections of an app to a site for which
	// it did not accept the certificate, instead of letting them through
	// untouched.
	BlockRefused bool `json:"block_refused,omitempty"`
	// Rules look at and change what the intercepted sites are sent and
	// answer.
	Rules []ContentRule `json:"rules,omitempty"`
}

// MITMAll is the entry of MITM.Domains that covers every site.
const MITMAll = "*"

// Sites is the list of the sites, ready for use.
func (m *MITM) Sites() *sitelist.List { return sitelist.Compile(m.Domains, m.SiteRules) }

// validate checks the settings and writes the names as they are compared.
func (m *MITM) validate() error {
	if len(m.Domains) > sitelist.Max {
		return fmt.Errorf("HTTPS interception: more than %d sites", sitelist.Max)
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range m.Domains {
		n, err := mitmDomain(d)
		if err != nil {
			return err
		}
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	m.Domains = out
	if len(m.SiteRules) > 0 {
		var err error
		if m.Domains, m.SiteRules, err = sitelist.Fold(slices.Concat(m.Domains, m.SiteRules)); err != nil {
			return fmt.Errorf("HTTPS interception: %w", err)
		}
		for _, a := range m.Sites().Actions {
			if _, err := (ContentRule{Apps: a.Apps}).AppRules(); err != nil {
				return fmt.Errorf("HTTPS interception: %w", err)
			}
		}
	}
	return m.validateRules()
}

// siteLines checks a policy's lines, and leaves the empty ones out.
func siteLines(lines []string) (out []string, err error) {
	if len(lines) > sitelist.Max {
		return nil, fmt.Errorf("more than %d sites", sitelist.Max)
	}
	var n sitelist.Limits
	for _, line := range lines {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if err := checkSiteLine(n.Read(line)); err != nil {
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
	for i := range c.MITM.SiteRules {
		out = append(out, &c.MITM.SiteRules[i])
	}
	for _, p := range c.Policies {
		for i := range p.MITM {
			out = append(out, &p.MITM[i])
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

// Intercepts are the lists of the policies that have one in use here, by the
// policy's id.
func (c *Config) Intercepts() map[int][]string {
	out := map[int][]string{}
	for _, p := range c.Policies {
		if len(p.MITM) > 0 && !p.MITMHeld {
			out[p.ID] = p.MITM
		}
	}
	return out
}

// Redirects are the redirect: rules of a policy, those in its rule lists too,
// whether they are used now or not. Such a rule says which site Snake shows,
// with its own certificate, for one on the policy's list (mitm.Request.To):
// where another device made one, the list waits for the person's yes.
func (c *Config) Redirects(p Policy) []string {
	domains, _, _ := c.SavedRules(p)
	return slices.DeleteFunc(domains, func(l string) bool { return !redirects.MatchString(l) })
}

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
		if len(p.MITM) == 0 || p.MITMHeld {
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

func mitmDomain(s string) (string, error) {
	d, not := strings.CutPrefix(strings.TrimSpace(s), "!")
	d = strings.ToLower(strings.TrimSpace(d))
	if d == MITMAll && !not {
		return d, nil
	}
	if d == "" && !not {
		return "", nil
	}
	if strings.Contains(d, ";") {
		return "", fmt.Errorf("HTTPS interception: %q is not the name of a site", s) // a line of SiteRules
	}
	d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
	d, _, _ = strings.Cut(d, "/")
	d = strings.TrimSuffix(strings.TrimPrefix(d, "*."), ".")
	if len(d) > 253 || !hostName.MatchString(d) {
		return "", fmt.Errorf("HTTPS interception: %q is not the name of a site", s)
	}
	if not {
		return "!" + d, nil
	}
	return d, nil
}
