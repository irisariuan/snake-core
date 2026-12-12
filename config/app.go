package config

import (
	"fmt"
	"path"
	"strings"
)

// AppRule matches the program that opened a connection.
//
//	/Applications/Safari.app   a path: that file, or everything inside that folder or bundle
//	/opt/tools/*/bin/curl      a path with *, ? and [a-z] (within one path element)
//	name:curl  or  curl        the executable's file name, any folder
//	name:Google Chrome*        file name with *, ? and [a-z]
//	id:com.apple.Safari        the app's bundle or package id, where the platform has one
//	children:/Applications/iTerm.app   also every program that app started, and what those started
//	children:name:code                 (children: goes in front of any of the forms above)
//
// Without children: a rule covers a program by its own file (a helper
// inside the app's bundle is covered by the bundle's path) and the
// services the system runs on the app's behalf (App.Owners), but not a
// program from elsewhere that the app starts (a shell's curl, an
// editor's git).
//
// Names and ids compare without regard to case. Paths compare exactly,
// except on Windows (see Fold).
type AppRule struct {
	Raw  string
	Kind string // path | name | id
	Glob bool
	Val  string
	// Children: the rule also covers programs started by a program it
	// covers, at any depth (App.Parents).
	Children bool
}

// App rule kinds.
const (
	AppPath = "path"
	AppName = "name"
	AppID   = "id"
)

// ParseApp parses one app rule.
func ParseApp(raw string) (AppRule, error) {
	s := strings.TrimSpace(raw)
	r := AppRule{Raw: s}
	if len(s) >= 9 && strings.EqualFold(s[:9], "children:") {
		r.Children = true
		s = strings.TrimSpace(s[9:])
	}
	lo := strings.ToLower(s)
	switch {
	case s == "":
		return r, fmt.Errorf("empty app rule")
	case strings.HasPrefix(lo, "id:"):
		r.Kind, r.Val = AppID, strings.ToLower(strings.TrimSpace(s[3:]))
	case strings.HasPrefix(lo, "name:"):
		r.Kind, r.Val = AppName, strings.ToLower(strings.TrimSpace(s[5:]))
	case strings.HasPrefix(lo, "path:"):
		r.Kind, r.Val = AppPath, cleanPath(strings.TrimSpace(s[5:]))
	case isPath(s):
		r.Kind, r.Val = AppPath, cleanPath(s)
	default:
		r.Kind, r.Val = AppName, lo
	}
	if r.Val == "" || r.Val == "/" {
		return r, fmt.Errorf("app rule %q matches nothing useful", raw)
	}
	if r.Kind == AppName && strings.ContainsAny(r.Val, `/\`) {
		return r, fmt.Errorf("app rule %q: a name has no folder; write the full path instead", raw)
	}
	r.Glob = strings.ContainsAny(r.Val, "*?[")
	if r.Glob {
		// path.Match only reports a bad pattern once it reaches the bad
		// part, so test against text that cannot end the match early.
		if _, err := path.Match(r.Val, r.Val); err != nil {
			return r, fmt.Errorf("app rule %q: bad pattern", raw)
		}
	}
	return r, nil
}

// isPath: absolute Unix path, or a Windows drive or UNC path.
func isPath(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\\`) {
		return true
	}
	return len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

// cleanPath uses forward slashes and drops a trailing one.
func cleanPath(s string) string {
	s = strings.ReplaceAll(s, `\`, "/")
	for len(s) > 1 && strings.HasSuffix(s, "/") {
		s = s[:len(s)-1]
	}
	return s
}

// App is what the platform found out about a connection's program.
type App struct {
	PID  int    `json:"pid,omitempty"`
	Path string `json:"path,omitempty"` // executable path
	ID   string `json:"id,omitempty"`   // bundle or package id, if known
	// Parents are the executable paths of the programs that started
	// this one: its parent first, then that one's parent, and so on,
	// where the platform can tell.
	Parents []string `json:"parents,omitempty"`
	// Owners are the apps this program works for without being
	// started by them: the system starts an app's services itself (on
	// macOS: XPC services, the web processes of a browser built on
	// WebKit). Executable paths of those apps' main programs; an app
	// that is among Parents is not listed again.
	Owners []string `json:"owners,omitempty"`
	// Fold: compare paths without regard to case (Windows).
	Fold bool `json:"-"`
}

// Known reports whether anything is known about the app.
func (a App) Known() bool { return a.Path != "" || a.ID != "" }

// Name is the executable's file name.
func (a App) Name() string {
	p := cleanPath(a.Path)
	return p[strings.LastIndexByte(p, '/')+1:]
}

// Match reports whether the rule covers the app: by itself, through
// an app it works for (Owners: a service the system runs for the app is
// part of the app, with or without children:), or, for a children:
// rule, through one of the programs that started it. Owners and
// parents are known by their path only, so an id: rule covers neither.
func (r AppRule) Match(a App) bool {
	if r.matchOne(a) {
		return true
	}
	// A service the system started itself has no parents. Something
	// a service started is a child again: children: decides.
	if len(a.Parents) == 0 || r.Children {
		for _, p := range a.Owners {
			if r.matchOne(App{Path: p, Fold: a.Fold}) {
				return true
			}
		}
	}
	if r.Children {
		for _, p := range a.Parents {
			if r.matchOne(App{Path: p, Fold: a.Fold}) {
				return true
			}
		}
	}
	return false
}

func (r AppRule) matchOne(a App) bool {
	switch r.Kind {
	case AppID:
		return a.ID != "" && globOrEq(r, strings.ToLower(a.ID))
	case AppName:
		n := strings.ToLower(a.Name())
		if n == "" {
			return false
		}
		// On Windows "name:curl" also means curl.exe.
		if bare, ok := strings.CutSuffix(n, ".exe"); ok && a.Fold && globOrEq(r, bare) {
			return true
		}
		return globOrEq(r, n)
	case AppPath:
		p, v := cleanPath(a.Path), r.Val
		if p == "" {
			return false
		}
		if a.Fold {
			p, v = strings.ToLower(p), strings.ToLower(v)
		}
		if !r.Glob {
			return p == v || strings.HasPrefix(p, v+"/")
		}
		// A pattern covers the path itself or any folder above it.
		for q := p; ; {
			if ok, _ := path.Match(v, q); ok {
				return true
			}
			i := strings.LastIndexByte(q, '/')
			if i <= 0 {
				return false
			}
			q = q[:i]
		}
	}
	return false
}

func globOrEq(r AppRule, s string) bool {
	if !r.Glob {
		return r.Val == s
	}
	ok, _ := path.Match(r.Val, s)
	return ok
}
