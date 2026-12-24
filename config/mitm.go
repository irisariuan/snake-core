package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/sitelist"
)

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
		l, err := n.Read(line)
		if err == nil && l.Action != nil {
			_, err = ContentRule{Apps: l.Action.Apps}.AppRules()
		}
		if err != nil {
			return nil, fmt.Errorf("%q: %w", line, err)
		}
		out = append(out, line)
	}
	return out, nil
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
// with its own certificate, for one on the policy's list (intercept.Request.To):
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
