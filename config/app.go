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
//
// Names and ids compare without regard to case. Paths compare exactly,
// except on Windows (see Fold).
type AppRule struct {
	Raw  string
	Kind string // path | name | id
	Glob bool
	Val  string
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

// Match reports whether the rule covers the app.
func (r AppRule) Match(a App) bool {
	switch r.Kind {
	case AppID:
		return a.ID != "" && globOrEq(r, strings.ToLower(a.ID))
	case AppName:
		n := strings.ToLower(a.Name())
		return n != "" && globOrEq(r, n)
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
