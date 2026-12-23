package config

import (
	"strings"
	"testing"
)

func TestChildrenDepth(t *testing.T) {
	const app = "/Applications/iTerm.app"
	main := app + "/Contents/MacOS/iTerm2"
	// iTerm starts zsh, zsh make, make git, git ssh.
	chain := []string{"/usr/bin/ssh", "/usr/bin/git", "/usr/bin/make", "/bin/zsh", main}
	at := func(steps int) App {
		i := len(chain) - 1 - steps
		a := App{PID: 100 + i, Path: chain[i], Parents: chain[i+1:]}
		for j := range a.Parents {
			a.ParentPIDs = append(a.ParentPIDs, a.PID+1+j)
		}
		return a
	}
	for opt, deepest := range map[string]int{
		"children:": 4, "children[depth=1]:": 1, "Children[ Depth = 3 ]: ": 3, "children[depth=9]:": 4, "[tag=x]:children[depth=2]:": 2,
	} {
		for _, val := range []string{app, "name:iTerm2", "pid:104"} {
			r, err := ParseApp(opt + val)
			if err != nil {
				t.Fatalf("%s%s: %v", opt, val, err)
			}
			for steps := 0; steps <= 4; steps++ {
				if got := r.Match(at(steps)); got != (steps <= deepest) {
					t.Errorf("%s%s, %d steps down: %v", opt, val, steps, got)
				}
			}
		}
	}

	// A program whose path is unknown is a step too.
	gap := App{Path: "/usr/bin/curl", Parents: []string{main}, ParentSteps: []int{2}, ParentPIDs: []int{7, 8}}
	// What a service of the app started, two steps down.
	owned := App{Path: "/usr/bin/curl", Parents: []string{"/bin/sh", "/System/svc"}, Owners: []string{main}}
	// The same when no path above it can be read.
	unknown := App{Path: "/usr/bin/curl", ParentPIDs: []int{7, 8}, Owners: []string{main}}
	// Counting starts at the nearest program of the app.
	nested := App{Path: "/usr/bin/curl", Parents: []string{app + "/Contents/Helpers/h", "/bin/sh", main}}
	service := App{Path: "/System/svc", Owners: []string{main}}
	for _, c := range []struct {
		name  string
		a     App
		depth string
		want  bool
	}{
		{"gap", gap, "1", false}, {"gap", gap, "2", true},
		{"owned", owned, "1", false}, {"owned", owned, "2", true},
		{"unknown", unknown, "1", false}, {"unknown", unknown, "2", true},
		{"nested", nested, "1", true}, {"service", service, "1", true},
	} {
		r, err := ParseApp("children[depth=" + c.depth + "]:" + app)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Match(c.a); got != c.want {
			t.Errorf("%s, depth %s: %v", c.name, c.depth, got)
		}
	}
}

func TestChildrenDepthProblems(t *testing.T) {
	for in, want := range map[string]string{
		"children[depth=0]:x":          "whole number from 1",
		"children[depth=-1]:x":         "whole number from 1",
		"children[depth=+1]:x":         "whole number from 1",
		"children[depth=1.5]:x":        "whole number from 1",
		"children[depth=all]:x":        "whole number from 1",
		"children[depth=]:x":           "whole number from 1",
		"children[depth]:x":            "whole number from 1",
		"children[depth=9999999999]:":  "whole number from 1",
		"children[]:x":                 "between [ and ]",
		"children[steps=2]:x":          "no option",
		"children[depth=1;depth=2]:x":  "twice",
		"children[depth=2":             "write the depth as in",
		"children[depth=2]x":           "write the depth as in",
		"children [depth=2]:x":         "write the depth as in",
		"children:[depth=2]:name:x":    "write the depth as in",
		"children:children(depth=2):x": "write the depth as in",
		"children(depth=2):x":          "write the depth as in",
		"children[depth=2]:children:x": "children once",
		"children:children[depth=2]:x": "children once",
		"children[depth=2]:[tag=a]:x":  "come before children",
		"children[depth=2]:":           "empty app rule",
		"children[depth=2]:device:tv":  "starts no programs",
	} {
		if _, err := ParseApp(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
	// Still a pattern for a program's name.
	if r, err := ParseApp("children[ab]"); err != nil || r.Children || r.Kind != AppName {
		t.Errorf("%+v, %v", r, err)
	}
	for line, want := range map[string]bool{
		"app[tag=x]:children[depth=2]:code":      true,
		"app[tag=x]:children[dep":                true,
		"app[tag=x]:children[0-9].example.com":   false,
		"app:(children[depth=2]:code):a.example": false,
	} {
		if AppText(line) != want {
			t.Errorf("AppText(%q) = %v", line, !want)
		}
	}
	s, err := ParseAppSite("app:(children[depth=2]:name:code):a.example")
	if err != nil || s.App.Depth != 2 || s.Domain != "a.example" {
		t.Errorf("%+v, %v", s, err)
	}
}
