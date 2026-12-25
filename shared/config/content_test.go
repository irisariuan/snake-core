package config

import (
	"slices"
	"testing"
)

func TestContentRules(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{ID: 1, Name: "A", Action: ActionDirect}}
	rule := ContentRule{Direction: ContentDownload, Where: ContentBody, Pattern: "x"}
	in := rule
	in.Sites = []string{" https://Example.com/Shop/?a=1 ", "!example.com/Shop/private", "/api", "", "*"}
	c.Policies[0].Content = []ContentRule{in}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	got := c.Policies[0].Content[0]
	if want := []string{"example.com/Shop", "!example.com/Shop/private", "*/api", "*"}; !slices.Equal(got.Sites, want) || got.Action != ContentRecord {
		t.Fatalf("%q %q", got.Sites, got.Action)
	}
	if in.Sites[0] != " https://Example.com/Shop/?a=1 " {
		t.Error("the caller's rule was changed")
	}
	got.Sites = got.Sites[:3]
	for _, c := range []struct {
		site, path string
		want       bool
	}{
		{"www.example.com", "/Shop", true}, {"example.com", "/Shop/cart", true}, {"example.com", "/Shopping", false}, {"example.com", "/shop", false},
		{"example.com", "/Shop/private/x", false}, {"other.test", "/api/v1", true}, {"other.test", "/", false},
	} {
		if got.CoversPath(c.site, c.path) != c.want {
			t.Errorf("%s%s: want %v", c.site, c.path, c.want)
		}
	}
	if only := (ContentRule{Sites: []string{"!example.com"}}); only.Covers("www.example.com") || !only.Covers("other.test") {
		t.Error("only exclusions")
	}
	for name, change := range map[string]func(*ContentRule){
		"direction":      func(r *ContentRule) { r.Direction = "" },
		"where":          func(r *ContentRule) { r.Where = "cookie" },
		"answer's url":   func(r *ContentRule) { r.Where = ContentURL },
		"action":         func(r *ContentRule) { r.Action = "route" },
		"no pattern":     func(r *ContentRule) { r.Pattern = "" },
		"bad regex":      func(r *ContentRule) { r.Pattern, r.Regex = "(", true },
		"empty match":    func(r *ContentRule) { r.Pattern, r.Regex = "a*", true },
		"every site out": func(r *ContentRule) { r.Sites = []string{"!*"} },
		"bad site":       func(r *ContentRule) { r.Sites = []string{"a b"} },
		"bad app":        func(r *ContentRule) { r.Apps = []string{"name:/(/"} },
	} {
		r := rule
		change(&r)
		c.Policies[0].Content = []ContentRule{r}
		if c.Validate() == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

// All of a policy's are checked, and they may wait.
func TestPolicyContent(t *testing.T) {
	c := Default()
	good := ContentRule{Direction: ContentDownload, Where: ContentBody, Pattern: "x", Sites: []string{" Example.com/ "}}
	c.Policies = []Policy{{ID: 1, Name: "A", Action: ActionDirect, Content: []ContentRule{good}, MITMHeld: true}}
	if err := c.Validate(); err != nil || c.Policies[0].Content[0].Sites[0] != "example.com" || !c.Policies[0].MITMHeld || good.Sites[0] != " Example.com/ " {
		t.Fatalf("%v %+v", err, c.Policies)
	}
	bad := good
	bad.Pattern = ""
	for _, rules := range [][]ContentRule{{good, bad}, make([]ContentRule, MaxContentRules+1)} {
		c.Policies[0].Content = rules
		if c.Validate() == nil {
			t.Errorf("%d rules were taken", len(rules))
		}
	}
	x, y := good, good
	x.Sites, x.Apps = nil, []string{}
	y.Sites = []string{}
	if !SameContent([]ContentRule{x}, []ContentRule{y}) || SameContent([]ContentRule{x}, []ContentRule{good}) || SameContent([]ContentRule{x}, nil) {
		t.Error("compared wrongly")
	}
}
