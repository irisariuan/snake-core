package config

import (
	"fmt"
	"slices"
	"strings"
)

// Profile is a named set of policies. The policy list is shared: each
// profile names the policies it uses, so one policy can serve several
// profiles. One profile runs at a time: the one linked to the saved
// router whose network the device is on, else the default profile, or
// the one the person picked by hand (ProfilePick).
type Profile struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	// Routers are the keys of saved routers whose network switches the
	// device to this profile. A router is linked to one profile at most.
	Routers []string `json:"routers,omitempty"`
	// Policies are the ids of the policies this profile uses. They keep
	// the policy list's order (first match wins).
	Policies []int `json:"policies"`
}

// Has reports whether the profile uses the policy.
func (p *Profile) Has(policyID int) bool { return slices.Contains(p.Policies, policyID) }

// Profile returns the profile with this id.
func (c *Config) Profile(id int) (*Profile, bool) {
	for i := range c.Profiles {
		if c.Profiles[i].ID == id {
			return &c.Profiles[i], true
		}
	}
	return nil, false
}

// Why a profile runs, as ProfileAt reports it.
const (
	ProfileByHand   = "picked"  // ProfilePick
	ProfileByRouter = "router"  // linked to the router of this network
	ProfileDefault  = "default" // DefaultProfile
)

// ProfileAt is the profile that runs at a place ("" away, else a saved
// router's key) and why. nil means every policy runs: there are no
// profiles, or none is picked, linked or default.
func (c *Config) ProfileAt(at string) (*Profile, string) {
	if len(c.Profiles) == 0 {
		return nil, ""
	}
	if c.ProfilePick != 0 {
		if p, ok := c.Profile(c.ProfilePick); ok {
			return p, ProfileByHand
		}
	}
	if at != "" {
		for i := range c.Profiles {
			if slices.Contains(c.Profiles[i].Routers, at) {
				return &c.Profiles[i], ProfileByRouter
			}
		}
	}
	if p, ok := c.Profile(c.DefaultProfile); ok {
		return p, ProfileDefault
	}
	return nil, ""
}

// validateProfiles checks the profiles and drops what points at nothing
// any more: a removed policy, a forgotten router, a missing default or
// pick. Saved routers must be known before it runs.
func (c *Config) validateProfiles() error {
	ids := map[int]bool{}
	names := map[string]bool{}
	linked := map[string]string{}
	policies := map[int]bool{}
	for _, p := range c.Policies {
		policies[p.ID] = true
	}
	for i := range c.Profiles {
		p := &c.Profiles[i]
		p.Name = strings.TrimSpace(p.Name)
		if p.ID <= 0 {
			return fmt.Errorf("profile %q: id must be positive", p.Name)
		}
		if ids[p.ID] {
			return fmt.Errorf("profile id %d is used twice", p.ID)
		}
		ids[p.ID] = true
		if p.Name == "" {
			return fmt.Errorf("profile %d has no name", p.ID)
		}
		if names[strings.ToLower(p.Name)] {
			return fmt.Errorf("two profiles are called %q", p.Name)
		}
		names[strings.ToLower(p.Name)] = true
		pols := []int{}
		for _, id := range p.Policies {
			if policies[id] && !slices.Contains(pols, id) {
				pols = append(pols, id)
			}
		}
		p.Policies = pols
		var routers []string
		for _, k := range p.Routers {
			if _, ok := c.SavedRouter(k); !ok || slices.Contains(routers, k) {
				continue
			}
			if other, ok := linked[k]; ok {
				return fmt.Errorf("a router is linked to both %q and %q; link it to one profile", other, p.Name)
			}
			linked[k] = p.Name
			routers = append(routers, k)
		}
		p.Routers = routers
	}
	if !ids[c.DefaultProfile] {
		c.DefaultProfile = 0
	}
	if !ids[c.ProfilePick] {
		c.ProfilePick = 0
	}
	return nil
}
