package config

import (
	"encoding/json"
	"testing"
)

func TestRoutersAndGroups(t *testing.T) {
	// A file of an older version: one router, no groups.
	var c Config
	if err := json.Unmarshal([]byte(`{"version":1,"mode":"connected","router":{"key":"k1","name":"Flat","port":9000},
		"policies":[{"id":1,"name":"p","enabled":true,"router_policy":"Tokyo"}]}`), &c); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Router != nil || len(c.Routers) != 1 || c.Routers[0].Key != "k1" || c.Routers[0].Group != OldRouterGroup || c.RouterPort != 9000 {
		t.Fatalf("moved: %+v, routers %+v, port %d", c.Router, c.Routers, c.RouterPort)
	}
	if ports := c.RouterPorts(); len(ports) != 1 || ports[0] != 9000 {
		t.Fatalf("ports %v", ports)
	}
	// Saved twice is refused.
	c.Routers = append(c.Routers, Router{Key: "k1", Name: "again"})
	if c.Validate() == nil {
		t.Fatal("a router saved twice was taken")
	}
	c.Routers = []Router{{Key: "k1", Group: " Home "}, {Key: "k2", Group: "Office", Port: 8500, Tags: []string{"5 GHz"}}}
	if err := c.Validate(); err != nil || c.Routers[0].Group != "Home" {
		t.Fatalf("%v, %+v", err, c.Routers)
	}
	if ports := c.RouterPorts(); len(ports) != 3 {
		t.Fatalf("ports %v", ports)
	}
	if r, ok := c.SavedRouter("k2"); !ok || r.Group != "Office" {
		t.Fatal("k2 not found")
	}

	p := Policy{RouterPolicy: "Tokyo", GroupPolicies: map[string]string{"Office": "Work", "Cafe": ""}}
	for group, want := range map[string]string{"Home": "Tokyo", "Office": "Work", "Cafe": "", "": "Tokyo"} {
		if got := p.RouterPolicyFor(group); got != want {
			t.Errorf("group %q: %q, want %q", group, got, want)
		}
	}
	// A policy with no tunnel is fine in connected mode when only a group names a router policy.
	c.Policies = []Policy{{ID: 1, Name: "p", Enabled: true, GroupPolicies: map[string]string{"Office": "Work"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Policies[0].GroupPolicies = map[string]string{"Office": ""}
	if c.Validate() == nil {
		t.Fatal("a policy with no tunnel and no router policy was taken")
	}
}
