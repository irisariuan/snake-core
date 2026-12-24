package config

import (
	"strings"
	"testing"
)

func TestValidateTags(t *testing.T) {
	c := Default()
	c.Tunnels = []Tunnel{{ID: "t", Type: TypeWireGuard, Enabled: true}}
	c.Policies = []Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"},
		Apps: []string{"[tag=safari;route=false]:/Applications/Safari.app"}, Domains: []string{"app[tag=Safari]:example.com"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// A site for an app the policy no longer names would go out directly
	// without a word.
	c.Policies[0].Apps = nil
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `tag "safari"`) {
		t.Errorf("unknown tag: %v", err)
	}
	c.Policies[0].Domains = []string{"app:(name:curl):example.com"}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	// Lists are shared by policies with different tags.
	c.RuleLists = []RuleList{{Name: "l", Domains: []string{"app[tag=x]:example.com"}}}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	c.RuleLists[0].Domains = []string{"app[tag=x:example.com"}
	if c.Validate() == nil {
		t.Error("a bad line in a list")
	}
}

func TestExcludedAddress(t *testing.T) {
	for _, tc := range []struct {
		line, want string // "" for not one
		bad        bool
	}{
		{"!192.0.2.1", "192.0.2.1/32", false},
		{" ! 192.0.2.9/24 # note", "192.0.2.0/24", false},
		{"!IP:2001:db8::1", "2001:db8::1/128", false},
		{"!::ffff:192.0.2.1", "192.0.2.1/32", false},
		{"!::ffff:192.0.2.0/120", "192.0.2.0/24", false},
		{"!cidr:nope", "", true},
		{"!example.com", "", false},
		{"!~192", "", false},
		{"192.0.2.1", "", false},
		{"!app[tag=a]:x.com", "", false},
	} {
		p, ok, err := ExcludedAddress(tc.line)
		if ok != (tc.want != "" || tc.bad) || (err != nil) != tc.bad || tc.want != "" && p.String() != tc.want {
			t.Errorf("%q: %v %v %v", tc.line, p, ok, err)
		}
	}
	if err := checkRules([]string{"!2001:db8::1", "!192.0.2.0/24", "app:(name:curl):!192.0.2.1"}, nil, nil); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"!cidr:nope", "app:(name:curl):!ip:nope"} {
		if checkRules([]string{bad}, nil, nil) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
