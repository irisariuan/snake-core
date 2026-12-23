package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMissing(t *testing.T) {
	work := []Missing{{Kind: MissingTunnel, ID: "w", Name: "Work", Type: TypeWireGuard}}
	base := func() *Config {
		c := Default()
		c.Tunnels = []Tunnel{{ID: "wg", Name: "Home", Type: TypeWireGuard}}
		c.Global.Tunnels = []string{"wg"}
		c.Folders = []Folder{{Name: "Abroad", Settings: Settings{Missing: work}}, {Name: "Plain"}}
		c.Policies = []Policy{
			{ID: 1, Name: "own missing", Missing: work, UID: "a"},
			{ID: 2, Name: "folder's missing", Folder: "Abroad", UID: "b"},
			{ID: 3, Name: "own tunnel", Folder: "Abroad", Tunnels: []string{"wg"}},
			{ID: 4, Name: "inherits", Folder: "Plain"},
			{ID: 5, Name: "router", Missing: []Missing{{Kind: MissingRouter, ID: "cabin", Name: "Cabin"}}, KillSwitch: Ptr(false)},
		}
		return c
	}
	c := base()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct {
		tunnels string
		kill    bool
	}{{"", true}, {"", true}, {"wg", false}, {"wg", false}, {"wg", true}} {
		p := c.Effective(c.Policies[i])
		if got := strings.Join(p.Tunnels, ","); got != want.tunnels || On(p.KillSwitch) != want.kill {
			t.Errorf("%s: tunnels %q, kill switch %v", p.Name, got, On(p.KillSwitch))
		}
	}
	// It comes back as it was saved.
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	back := Default()
	if err := json.Unmarshal(b, back); err != nil {
		t.Fatal(err)
	}
	if p := back.Policies[0]; p.UID != "a" || len(p.Missing) != 1 || p.Missing[0] != work[0] || len(back.Folders[0].Missing) != 1 {
		t.Errorf("read back: %+v", p)
	}

	c = base()
	c.Policies[1].UID = "a"
	if err := c.Validate(); err != nil || c.Policies[0].UID != "a" || c.Policies[1].UID != "" {
		t.Errorf("one uid on two policies: %v, %+v", err, c.Policies)
	}
	c = base()
	c.Policies[0].Missing = []Missing{{Kind: "app"}}
	if err := c.Validate(); err == nil {
		t.Error("an unknown kind was taken")
	}
	c = base()
	c.Profiles = []Profile{{ID: 1, Name: "A", UID: "x"}, {ID: 2, Name: "B", UID: "x"}}
	if err := c.Validate(); err != nil || c.Profiles[0].UID != "x" || c.Profiles[1].UID != "" {
		t.Errorf("one uid on two profiles: %v, %+v", err, c.Profiles)
	}
	// A router that is not saved here, and no tunnel at all: refused traffic,
	// not a configuration that cannot be saved.
	c = base()
	c.Global.Tunnels, c.Policies = nil, []Policy{{ID: 1, Name: "router", Action: ActionVia, Via: "cabin", OtherRouters: Place{Action: ActionVia, Via: "cabin"},
		Missing: []Missing{{Kind: MissingRouter, ID: "cabin", Name: "Cabin"}}}}
	if err := c.Validate(); err != nil || !On(c.Effective(c.Policies[0]).KillSwitch) {
		t.Errorf("a missing router: %v", err)
	}
	c.Policies[0].Via = "other"
	if err := c.Validate(); err == nil {
		t.Error("a router that is neither saved nor missing was taken")
	}
	c = base()
	c.Folders[1].Missing = []Missing{{Kind: MissingRouter, ID: "cabin", Name: "Cabin"}}
	if err := c.Validate(); err == nil {
		t.Error("a folder names no router")
	}
	// Nothing is taken for granted without the word that a tunnel is missing.
	c = base()
	c.Global.Tunnels, c.Policies = nil, []Policy{{ID: 1, Name: "none"}}
	if err := c.Validate(); err == nil {
		t.Error("a policy without a tunnel was taken")
	}
}
