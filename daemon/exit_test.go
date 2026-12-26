package daemon

import (
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// A direct path away from home is for the exit the policy has there, not for
// that of another profile.
func TestAwayUses(t *testing.T) {
	to := func(id, router, rp, tunnel string) config.Exit {
		return config.Exit{ID: id, Name: id, Kind: config.ExitRouter, Router: router, RouterPolicy: rp, Tunnels: []string{tunnel}, KillSwitch: true}
	}
	c := &config.Config{Version: 1, UseExits: true,
		Tunnels:  []config.Tunnel{{ID: "a", Name: "A", Type: config.TypeWireGuard}, {ID: "b", Name: "B", Type: config.TypeWireGuard}},
		Routers:  []config.Router{{Key: "R1", Name: "One", Tunnel: "a"}, {Key: "R2", Name: "Two", Tunnel: "b"}},
		Exits:    []config.Exit{to("jp", "R1", "JP", "a"), to("us", "R2", "US", "b")},
		Policies: []config.Policy{{ID: 1, Name: "P", Enabled: true, Exit: "jp"}},
		Profiles: []config.Profile{{ID: 1, Name: "Two", Routers: []string{"R2"}, Policies: []int{1}, Exits: map[int]string{1: "us"}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for pick, want := range map[int]awayUse{0: {"R1", "JP", "", 1}, 1: {"R2", "US", "", 1}} {
		c.ProfilePick = pick
		if got := awayUses(c); len(got) != 1 || got[0] != want {
			t.Errorf("profile %d: %+v, want %+v", pick, got, want)
		}
	}
}

// What a followed router adds, switches and removes also changes in the
// profile for away that was made beside the router's.
func TestFollowBesideProfile(t *testing.T) {
	router := routerPolicies()
	c, m := fitted(t, followConfig(), map[string]*followed{testRouter: {Policies: router}})
	flat := m[testRouter].Profile
	prof, _ := c.Profile(flat)
	c.Profiles = append(c.Profiles, config.Profile{ID: 90, Name: "Away", Policies: slices.Clone(prof.Policies), Beside: flat})
	more := router
	more.Policies = slices.Clone(router.Policies)
	more.Policies[0].Enabled = !more.Policies[0].Enabled
	// The person had switched it in the router's profile before.
	first := m[testRouter].IDs[more.Policies[0].ID]
	prof, _ = c.Profile(flat)
	if prof.Has(first) {
		prof.Policies = slices.DeleteFunc(slices.Clone(prof.Policies), func(id int) bool { return id == first })
	} else {
		prof.Policies = append(slices.Clone(prof.Policies), first)
	}
	added := more.Policies[1]
	added.ID, added.Name, added.Enabled = 77, "Added", true
	more.Policies = append(more.Policies, added)
	m[testRouter].Policies = more
	got, left := fitted(t, c, m)
	a, _ := got.Profile(flat)
	b, _ := got.Profile(90)
	if !a.Has(policyNamed(t, got, "Added").ID) || !slices.Equal(slices.Sorted(slices.Values(a.Policies)), slices.Sorted(slices.Values(b.Policies))) {
		t.Errorf("%v beside %v", b.Policies, a.Policies)
	}
	// What the person switched in one of the two stays.
	b.Policies = b.Policies[:1]
	if got, _ = fitted(t, got, left); len(got.Profiles[len(got.Profiles)-1].Policies) != 1 {
		t.Errorf("%+v", got.Profiles)
	}
}
