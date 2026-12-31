package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestMITMDomains(t *testing.T) {
	var c MITM
	c.Domains = []string{" Example.com ", "*.example.com", "https://shop.test/cart", "! Bank.example.com.", "", "*"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com", "shop.test", "!bank.example.com", "*"}; !slices.Equal(c.Domains, want) {
		t.Fatalf("%q", c.Domains)
	}
	c.Domains = c.Domains[:3]
	for name, want := range map[string]bool{
		"example.com": true, "www.example.com": true, "notexample.com": false, "com": false, "shop.test": true,
		"bank.example.com": false, "a.bank.example.com": false, "mybank.example.com": true, "other.test": false,
	} {
		if c.Sites().Covers(name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	for _, bad := range []string{"!", "!*", "a b", "faß.de", "ex*mple.com", "example.com:8443"} {
		c.Domains = []string{bad}
		if c.Validate() == nil {
			t.Errorf("%q was taken as %q", bad, c.Domains)
		}
	}
}

func TestMITMSiteRules(t *testing.T) {
	var c MITM
	// An app saves the whole list as rules; what older versions know goes back.
	c.SiteRules = []string{"Example.com", "!bank.example.com"}
	if err := c.Validate(); err != nil || !slices.Equal(c.Domains, []string{"example.com", "!bank.example.com"}) || c.SiteRules != nil {
		t.Fatalf("%+v %v", c, err)
	}
	// Never a part of the list there: what is left out could be missing.
	c.SiteRules = []string{"!~bank", "=one.test"}
	for range 2 {
		if err := c.Validate(); err != nil || c.Domains != nil || !slices.Equal(c.SiteRules, []string{"example.com", "!bank.example.com", "!~bank", "=one.test"}) {
			t.Fatalf("%+v %v", c, err)
		}
	}
	for name, want := range map[string]bool{"www.example.com": true, "mybank.example.com": false, "one.test": true, "a.one.test": false} {
		if c.Sites().Covers(name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	c = MITM{Domains: []string{"drop:a.test/ads"}}
	if c.Validate() == nil {
		t.Error("a line with an action was cut to its site")
	}
	c = MITM{SiteRules: []string{"redirect:a.test;to:b.test"}}
	if c.Validate() == nil {
		t.Error("redirect: was taken")
	}
	c.SiteRules = []string{`drop[app="name:curl"]:a.test`}
	if err := c.Validate(); err != nil || len(c.SiteRules) != 1 || len(c.Sites().Actions) != 1 {
		t.Errorf("%+v %v", c, err)
	}
	c.SiteRules = []string{"drop[app=pid:x]:a.test"}
	if c.Validate() == nil {
		t.Error("an app that is none was taken")
	}
}

// The list for what no policy takes is a router's. A device has no page that
// shows one, so what a file or an app says there is not used, and not kept.
func TestNoListForAllHere(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	b := `{"mitm":{"on":true,"domains":["a.test"],"site_rules":["drop:b.test/x"],"rules":[{"direction":"download","where":"body","pattern":"x"}]}}`
	if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if (&Config{MITM: MITM{SiteRules: []string{"drop:b.test;text:a b"}}}).OldSiteLines() != nil {
		t.Error("a backup is refused for a line that is not used")
	}
	if got, _ := json.Marshal(c.MITM); string(got) != `{"on":true}` || len(c.Intercepts()) != 0 {
		t.Errorf("%s", got)
	}
}

func TestPolicyMITM(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{ID: 1, UID: "u1", Name: "A", Action: ActionDirect, MITM: []string{" Example.com ", "", "drop:a.test/ads"}},
		{ID: 2, UID: "u2", Name: "B", Action: ActionDirect, MITMHeld: true}, {ID: 3, UID: "u3", Name: "C", Action: ActionDirect, MITM: []string{"*"}, MITMHeld: true}}
	if err := c.Validate(); err != nil || !slices.Equal(c.Policies[0].MITM, []string{"Example.com", "drop:a.test/ads"}) || c.Policies[1].MITMHeld || !c.Policies[2].MITMHeld {
		t.Fatalf("%v %+v", err, c)
	}
	if got := c.Intercepts(); len(got) != 1 || len(got[1].Lines) != 2 {
		t.Fatalf("%v", got)
	}
	c.Policies[2].MITMHeld = false
	if len(c.Intercepts()) != 2 {
		t.Error("a policy is still held")
	}
	for _, bad := range []string{"1.2.3.4", "drop:", "redirect:a.test;to:b.test", "drop[app=pid:x]:a.test"} {
		c.Policies[0].MITM = []string{bad}
		if c.Validate() == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

func TestLoadQuotesSavedValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	b := `{"policies":[{"id":1,"name":"p","action":"direct","mitm":["drop:a.test;text:a b","replace:b.test;text:x: 1;to:y"]}]}`
	if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil || !slices.Equal(c.Policies[0].MITM, []string{`drop:a.test;text:"a b"`, `replace:b.test;text:"x: 1";to:y`}) {
		t.Fatalf("%+v %v", c, err)
	}
	// Once: the file then says that its lines are new.
	c.Policies[0].MITM[0] = `drop:a.test;text:"ads" # why`
	if err := errors.Join(c.Validate(), c.Save(path)); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(path); err != nil || c.Policies[0].MITM[0] != `drop:a.test;text:"ads" # why` {
		t.Fatalf("%+v %v", c, err)
	}
	if err := c.OldSiteLines(); err != nil {
		t.Error(err)
	}
	if c.QuotedSites = false; c.OldSiteLines() == nil {
		t.Error("a line that can be read in two ways was taken")
	}
	// What someone writes now is refused instead.
	c.Policies[0].MITM = []string{"drop:a.test;text:a b"}
	if err := c.Validate(); err == nil {
		t.Error("a value without quotation marks was taken")
	}
}

// A name may have a _, alone too and next to other lines.
func TestUnderscoreNames(t *testing.T) {
	if err := (DNS{Server: "192.0.2.1", Protocol: DNSOverTLS, TLSName: "my_dns.example.com"}).Check(); err != nil {
		t.Error(err)
	}
	want := []string{"my_site.example.com", "!my_nas"}
	for _, rules := range [][]string{nil, {"drop:example.org"}} {
		m := MITM{Domains: slices.Clone(want), SiteRules: rules}
		if err := m.Validate(); err != nil {
			t.Errorf("with %q: %v", rules, err)
		}
	}
}

// Lines that loaded before there were groups in them still do.
func TestLoadOldPatterns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	b, _ := json.Marshal(map[string]any{"version": 1, "mode": "isolated", "policies": []any{map[string]any{"id": 1, "name": "p", "action": "direct",
		"domains": []string{"drop:(~ads|tracker)", "drop:(*.a.com|b)", "if:(~a|b);then:route:c.com"}}}})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Error(err)
	}
}

// A file from before "*" and "**" differed keeps its meaning, once.
func TestLoadStars(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	b := `{"quoted_sites":true,"policies":[{"id":1,"name":"p","action":"direct","domains":["a.test"],"mitm":["*","drop:**/x"],"mitm_lists":["L"],"mitm_held":true,"mitm_agreed":{"lines":["*"]},"rules_here":{"mitm":["*","drop:**/x"]}}],"mitm_lists":[{"name":"L","lines":["* # all"]}]}`
	if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	p := c.Policies[0]
	if !slices.Equal(p.MITM, []string{"**", "drop:*/x"}) || !slices.Equal(p.MITMAgreed.Lines, []string{"**"}) || c.MITMLists[0].Lines[0] != "** # all" || c.NamedStars || p.RulesHere == nil || len(p.RulesHere.MITM) != 2 {
		t.Fatalf("%+v %+v", p, c.MITMLists)
	}
	c.Policies[0].MITM = []string{"*", "drop:**/x"}
	c.Policies[0].MITMHeld, c.Policies[0].MITMLists = false, nil
	if err := c.Validate(); err != nil || !c.NamedStars {
		t.Fatal(err)
	}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(path); err != nil || !slices.Equal(c.Policies[0].MITM, []string{"*", "drop:**/x"}) {
		t.Fatalf("%v %+v", err, c.Policies)
	}
	if in := c.Intercepts()[1]; !slices.Equal(in.Sites, []string{"a.test"}) {
		t.Errorf("%+v", in)
	}
	if c.OldSiteLines() != nil {
		t.Error("a backup of this version is refused")
	}
	if c.NamedStars = false; c.OldSiteLines() == nil {
		t.Error("a backup of an older version is taken as it is")
	}
}
