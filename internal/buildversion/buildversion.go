// Package buildversion reads a program's version from the commit Go
// records in it at build time.
package buildversion

import "runtime/debug"

// Get gives the version of the running program, like the
// `git describe --always --dirty` the phone builds use when there is no
// tag: the commit's first 7 hex digits (git may print more to keep the
// prefix unique), with "-dirty" when the files had
// changes that were not committed. Go counts untracked files as changes
// (it runs `git status --porcelain`), git describe does not. "" when the
// program has no commit recorded (go run, go test, built outside git or
// with -buildvcs=false).
func Get() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return fromSettings(info.Settings)
}

func fromSettings(settings []debug.BuildSetting) string {
	var rev string
	dirty := false
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return ""
	}
	if len(rev) > 7 {
		rev = rev[:7]
	}
	if dirty {
		rev += "-dirty"
	}
	return rev
}
