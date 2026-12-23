package config

import (
	"fmt"
	"strings"
)

// MITM is HTTPS interception: Snake answers this device's connections to
// the listed sites itself, with certificates of an authority that only
// this device has and has to trust, and opens its own connections to the
// sites, with their names hidden (Encrypted Client Hello) where the site
// can do that. The settings are the router's (its "mitm"), as far as they
// make sense on one device. Connections of devices that this computer
// serves are never intercepted.
type MITM struct {
	On bool `json:"on,omitempty"`
	// Domains are the sites: a name covers its subdomains too, "*" is
	// every site, and "!name" is never intercepted, whatever else is
	// listed. The order means nothing.
	Domains []string `json:"domains,omitempty"`
	// ECHOnly intercepts only sites whose name can be hidden.
	ECHOnly bool `json:"ech_only,omitempty"`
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

// maxMITMDomains bounds the list: it is gone through for every connection.
const maxMITMDomains = 10000

// validate checks the settings and writes the names as they are compared.
func (m *MITM) validate() error {
	if len(m.Domains) > maxMITMDomains {
		return fmt.Errorf("HTTPS interception: more than %d sites", maxMITMDomains)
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
	return m.validateRules()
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

// Covers reports whether the list covers a site (a lower case name).
func (m *MITM) Covers(name string) bool {
	in := false
	for _, d := range m.Domains {
		d, not := strings.CutPrefix(d, "!")
		if d != MITMAll && d != name && !(strings.HasSuffix(name, d) && name[len(name)-len(d)-1] == '.') {
			continue
		}
		if not {
			return false
		}
		in = true
	}
	return in
}
