package config

import "testing"

func TestAppRuleChildren(t *testing.T) {
	iterm, err := ParseApp("children:/Applications/iTerm.app")
	if err != nil || !iterm.Children || iterm.Kind != AppPath || iterm.Val != "/Applications/iTerm.app" {
		t.Fatalf("parsed %+v, %v", iterm, err)
	}
	code, err := ParseApp("Children: name:Code*")
	if err != nil || !code.Children || code.Kind != AppName || !code.Glob {
		t.Fatalf("parsed %+v, %v", code, err)
	}
	plain, _ := ParseApp("/Applications/iTerm.app")
	curl := App{Path: "/usr/bin/curl", Parents: []string{"/bin/zsh", "/Applications/iTerm.app/Contents/MacOS/iTerm2"}}
	git := App{Path: "/usr/bin/git", Parents: []string{"/Applications/Visual Studio Code.app/Contents/MacOS/Code"}}
	alone := App{Path: "/usr/bin/curl"}
	for _, c := range []struct {
		what string
		r    AppRule
		a    App
		want bool
	}{
		{"grandchild of the app", iterm, curl, true},
		{"the app itself", iterm, App{Path: "/Applications/iTerm.app/Contents/MacOS/iTerm2"}, true},
		{"same program started by something else", iterm, alone, false},
		{"child of another app", iterm, git, false},
		{"no children: without the option", plain, curl, false},
		{"by name with a pattern", code, git, true},
	} {
		if got := c.r.Match(c.a); got != c.want {
			t.Errorf("%s: got %v", c.what, got)
		}
	}
	if _, err := ParseApp("children:"); err == nil {
		t.Error("children: alone must be refused")
	}
	id, _ := ParseApp("children:id:com.example.app")
	if id.Match(App{Path: "/usr/bin/curl", Parents: []string{"/Applications/Example.app/Contents/MacOS/Example"}}) {
		t.Error("an id rule cannot cover children: parents are known by path only")
	}
}
