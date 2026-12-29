package config

import (
	"fmt"
	"slices"
	"strings"
)

// Profile is a named set of policies. The policy list is shared: each
// profile names the policies that are on in it, so one policy can serve
// several profiles. While a profile runs, a policy's switch in the apps
// is the profile's (Policies), not the policy's own Enabled, which only
// counts while no profile runs. One profile runs at a time: the one linked to the saved
// router whose network the device is on, else the default profile, or
// the one the person picked by hand (ProfilePick).
type Profile struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	// Routers are the keys of saved routers whose network switches the
	// device to this profile. A router is linked to one profile at most.
	Routers []string `json:"routers,omitempty"`
	// Policies are the ids of the policies that are on in this profile.
	// They keep the policy list's order (first match wins).
	Policies []int `json:"policies"`
	// Exits are the exits that policies have while this profile runs, by the
	// policies' ids, where they are other than the policy's own (Policy.Exit).
	Exits map[int]string `json:"exits,omitempty"`
	// UID is the profile's identity on all of the person's devices, as
	// Policy.UID.
	UID string `json:"uid,omitempty"`
	// From is set on the profile that follows a router's policies.
	From *Origin `json:"from,omitempty"`
	// Beside is the id of the profile that follows a router and that this one
	// was made from (makeExits): what the router adds or switches changes in
	// both. 0: none.
	Beside int `json:"beside,omitempty"`
	// OnlyHere keeps it on this device (onlyhere.go).
	OnlyHere bool `json:"only_here,omitempty"`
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

// FolderOn reports whether every folder the policy is in is on.
func (c *Config) FolderOn(p Policy) bool {
	for _, f := range c.folderChain(p.Folder) {
		if f.Off {
			return false
		}
	}
	return true
}

// On reports whether a policy is on while prof runs (nil: no profile
// runs, so its own switch counts). A folder that is off turns it off in
// every profile.
func (c *Config) On(p Policy, prof *Profile) bool {
	if !c.FolderOn(p) {
		return false
	}
	if prof == nil {
		return p.Enabled
	}
	return prof.Has(p.ID)
}

// MayRun reports whether a policy is on in any profile, or on by its own
// switch while no profile runs: whether it can route somewhere, so its
// tunnels are kept up.
func (c *Config) MayRun(p Policy) bool {
	if !c.FolderOn(p) {
		return false
	}
	if p.Enabled {
		return true
	}
	for i := range c.Profiles {
		if c.Profiles[i].Has(p.ID) {
			return true
		}
	}
	return false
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
	ids, uids := map[int]bool{}, map[string]bool{}
	names := map[string]bool{}
	linked := map[string]string{}
	policies := map[int]bool{}
	for _, p := range c.Policies {
		// Before ProfileSwitches, a profile ran only its policies that
		// were switched on: keep the others out of it.
		policies[p.ID] = p.Enabled || c.ProfileSwitches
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
		if uids[p.UID] {
			p.UID = ""
		}
		uids[p.UID] = true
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
	for i := range c.Profiles {
		if p := &c.Profiles[i]; !ids[p.Beside] || p.Beside == p.ID {
			p.Beside = 0
		}
	}
	if !ids[c.DefaultProfile] {
		c.DefaultProfile = 0
	}
	if !ids[c.ProfilePick] {
		c.ProfilePick = 0
	}
	c.ProfileSwitches = true
	return nil
}
