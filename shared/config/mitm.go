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
	// Domains are the sites for the connections that no policy takes. Only a
	// router has them (Config.Network); a device has the policies' own lines
	// alone (Policy.MITM). A name covers its subdomains too, "*" is every
	// site, and "!name" is never intercepted, whatever else is listed. The
	// order means nothing.
	Domains []string `json:"domains,omitempty"`
	// SiteRules are the sites when the list needs more than Domains can
	// say: lines of the rule format, as package shared/sitelist reads them.
	// A line can also say what is done with the site's traffic.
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
	// KeepBodies is how much of one body live traffic keeps, in bytes: 0 is
	// the start of texts and small pictures, KeepAll everything.
	KeepBodies int64 `json:"keep_bodies,omitempty"`
	// OnlyWatched has requests noted only while an app shows them. Without it
	// the newest are noted always. Headers and bodies are kept in neither
	// case, only while live traffic is on.
	OnlyWatched bool `json:"only_watched,omitempty"`
	// AcceptIncoming has rules that come from elsewhere used at once, where
	// they would wait for the person's yes: redirect: rules that a followed
	// router changes, and in the apps new versions of MITMLists and rules
	// from the person's other devices. What waits already goes on waiting.
	// What a computer that manages this one had a part in waits always, and
	// so do the rules of a policy whose id the router used for another one.
	AcceptIncoming bool `json:"accept_incoming,omitempty"`
}

// KeepAll is MITM.KeepBodies without a limit.
const KeepAll = -1

// MITMAll is the entry of MITM.Domains that covers every site.
const MITMAll = "*"

// Sites is the list of the sites, ready for use.
func (m *MITM) Sites() *sitelist.List {
	return sitelist.Compile(m.Domains, sitelist.Everywhere(m.SiteRules))
}

// Validate checks the settings and writes the names as they are compared.
func (m *MITM) Validate() error {
	if m.KeepBodies < KeepAll {
		return fmt.Errorf("HTTPS interception: %d is no size of a body", m.KeepBodies)
	}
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
	return nil
}

// hostName is the name of a host. Some have a _, which browsers and
// certificates take too.
var hostName = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9._-]*[A-Za-z0-9_])?$`)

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
