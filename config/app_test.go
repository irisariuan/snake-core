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

// A service the system runs for an app follows the app's rules without
// children:, by path and by name; an id: rule cannot (an owner is known
// by its path only).
func TestAppRuleOwners(t *testing.T) {
	net := App{
		Path:   "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
		Owners: []string{"/Applications/Safari.app/Contents/MacOS/Safari"},
	}
	for rule, want := range map[string]bool{
		"/Applications/Safari.app":          true,
		"name:safari":                       true,
		"children:/Applications/Safari.app": true,
		"name:com.apple.WebKit.Networking":  true,
		"/Applications/Firefox.app":         false,
		"id:com.apple.Safari":               false,
	} {
		r, err := ParseApp(rule)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Match(net); got != want {
			t.Errorf("%s matches Safari's network service = %v, want %v", rule, got, want)
		}
	}
	// A tool that the service started is a child: only children: covers it.
	tool := App{Path: "/usr/bin/curl", Parents: []string{net.Path}, Owners: net.Owners}
	if r, _ := ParseApp("/Applications/Safari.app"); r.Match(tool) {
		t.Error("a program started by a service matched without children:")
	}
	if r, _ := ParseApp("children:/Applications/Safari.app"); !r.Match(tool) {
		t.Error("a program started by a service did not match with children:")
	}
	// The same service working for no one, or for another app, is free.
	alone := App{Path: net.Path}
	if r, _ := ParseApp("/Applications/Safari.app"); r.Match(alone) {
		t.Error("a service with no owner matched an app's rule")
	}
}

func TestAppNameWindows(t *testing.T) {
	win := App{Path: `C:\Program Files\Git\mingw64\bin\curl.exe`, Fold: true}
	for rule, want := range map[string]bool{
		"name:curl":                 true,
		"name:curl.exe":             true,
		"name:CURL.EXE":             true,
		"name:cur*":                 true,
		"name:git":                  false,
		`C:\Program Files\Git`:      true,
		`c:\program files\git`:      true,
		`C:/Program Files/Git`:      true,
		`C:\Program Files\GitHub`:   false,
		`children:C:\Program Files`: true,
	} {
		r, err := ParseApp(rule)
		if err != nil {
			t.Fatalf("%s: %v", rule, err)
		}
		if got := r.Match(win); got != want {
			t.Errorf("%s: got %v, want %v", rule, got, want)
		}
	}
	// Elsewhere a file called curl.exe is not "curl".
	r, _ := ParseApp("name:curl")
	if r.Match(App{Path: "/usr/local/bin/curl.exe"}) {
		t.Error("name:curl matched curl.exe without Fold")
	}
}
