package config

import (
	"fmt"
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
