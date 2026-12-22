package config

import (
	"strings"
	"testing"
)

func TestAppOptions(t *testing.T) {
	for in, want := range map[string]AppRule{
		"[tag=Safari]:/Applications/Safari.app":             {Tag: "safari", Kind: AppPath, Val: "/Applications/Safari.app"},
		"[route=false,tag=safari]:/Applications/Safari.app": {Tag: "safari", Limited: true, Kind: AppPath, Val: "/Applications/Safari.app"},
		"[ tag = my web ; route = 0 ]: name:curl":           {Tag: "my web", Limited: true, Kind: AppName, Val: "curl"},
		"[route=true]:pid:12":                               {Kind: AppPID, Val: "12"},
		"[tag=x]:children:name:code":                        {Tag: "x", Kind: AppName, Val: "code"},
		"[Cc]hrome":                                         {Kind: AppName, Val: "[cc]hrome"},
	} {
		r, err := ParseApp(in)
		if err != nil || r.Tag != want.Tag || r.Limited != want.Limited || r.Kind != want.Kind || !strings.EqualFold(r.Val, want.Val) {
			t.Errorf("%s: %+v, %v", in, r, err)
		}
	}
	for _, in := range []string{
		"[]:curl", "[tag=]:curl", "[tag=a;tag=b]:curl", "[route=maybe;tag=a]:curl", "[colour=red]:curl", "[safari]:curl",
		"[route=false]:curl", "[tag=a]:", "[tag=a]curl", "[tag=a", "[tag=a(b]:curl", "[route=true;route=false;tag=a]:curl",
	} {
		if r, err := ParseApp(in); err == nil {
			t.Errorf("%s: no error, %+v", in, r)
		}
	}
	if CheckLeftOut("[tag=a]:curl") == nil || CheckLeftOut("[Cc]url") != nil {
		t.Error("left out apps take no options")
	}
}

func TestParseAppSite(t *testing.T) {
	for in, want := range map[string]AppSite{
		"app[tag=Safari]:YouTube.com # videos":           {Tag: "safari", Domain: "YouTube.com"},
		"APP[tag=safari]: !ads.example":                  {Tag: "safari", Domain: "!ads.example"},
		"app[tag=safari]:cidr:192.0.2.7/24":              {Tag: "safari", CIDR: "192.0.2.0/24"},
		"app[tag=safari]:2001:db8::1":                    {Tag: "safari", CIDR: "2001:db8::1/128"},
		"app[tag=safari]:asn:AS13335":                    {Tag: "safari", ASN: 13335},
		`app:(C:\Program Files (x86)\a.exe):example.com`: {App: AppRule{Raw: `C:\Program Files (x86)\a.exe`}, Domain: "example.com"},
		"app:( name:/^python(3)?$/ ):re:^a #b":           {App: AppRule{Raw: "name:/^python(3)?$/"}, Domain: "re:^a #b"},
		"app:(pid:4321):192.0.2.1":                       {App: AppRule{Raw: "pid:4321"}, CIDR: "192.0.2.1/32"},
		"app:(name:curl):drop:cidr:192.0.2.0/24":         {App: AppRule{Raw: "name:curl"}, Domain: "drop:cidr:192.0.2.0/24"},
	} {
		s, err := ParseAppSite(in)
		if err != nil || !IsAppSite(in) || s.Tag != want.Tag || s.App.Raw != want.App.Raw || s.Domain != want.Domain || s.CIDR != want.CIDR || s.ASN != want.ASN {
			t.Errorf("%s: %+v, %v", in, s, err)
		}
	}
	for _, in := range []string{
		"app[tag=a]", "app[tag=a]:", "app[tag=a]: # x", "app[tag=a:example.com", "app[tag=a;route=false]:example.com", "app[]:example.com",
		"app:(name:curl:example.com", "app:(name:curl)example.com", "app:():example.com", "app:([tag=a]:curl):example.com",
		"app[tag=a]:if:x.example;then:route:y.example", "!app[tag=a]:example.com", "app[tag=a]:exa mple.com", "app[tag=a]:asn:x", "app[tag=a]:drop[ttl=60]:x.com", "app[tag=a]:drop:asn:13335", "app[tag=a]:cidr:x",
	} {
		if s, err := ParseAppSite(in); err == nil || !IsAppSite(in) {
			t.Errorf("%s: no error, %+v", in, s)
		}
	}
	for _, in := range []string{"app.example.com", "app", "apps.com", "app:name:curl", "example.com", "*.app"} {
		if IsAppSite(in) {
			t.Errorf("%s is no rule for one app", in)
		}
	}
}

func TestAppText(t *testing.T) {
	for in, want := range map[string]bool{
		"app:name:curl": true, "app:(old) tool": true, "app:(name:curl):example.com": false,
		"app[tag=a]:/Applications/Safari.app": true, `app[tag=a]:C:\x.exe`: true, "app[tag=a]:name:Safari": true,
		"app[tag=a]:example.com": false, "app[tag=a]:192.0.2.1": false, "app[tag=a]:cidr:192.0.2.0/24": false,
		"app[route=false;tag=a]:Safari": true,
	} {
		if AppText(in) != want {
			t.Errorf("%s: want app line %v", in, want)
		}
	}
}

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
