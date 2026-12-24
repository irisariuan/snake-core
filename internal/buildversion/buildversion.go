// Package buildversion gives a program's version: the one its build script
// set, or else the commit Go records in it at build time.
package buildversion

import "runtime/debug"

// Stamp is the version the build scripts for computers set, with
// -ldflags "-X github.com/irisariuan/snake-core/internal/buildversion.Stamp=...".
// Go leaves its own record of the commit out without a word in some setups
// (GOFLAGS=-buildvcs=false, no git on the PATH), and the apps then showed
// "dev" as the helper's version.
var Stamp string

// Get gives the version of the running program: Stamp when it is set, else
// one read from the commit Go recorded, like the
// `git describe --always --dirty` the phone builds use when there is no
// tag: the commit's first 7 hex digits (git may print more to keep the
// prefix unique), with "-dirty" when the files had
// changes that were not committed. Go counts untracked files as changes
// (it runs `git status --porcelain`), git describe does not. "" when there
// is no Stamp and no commit recorded (go run, go test, built outside git or
// with -buildvcs=false).
func Get() string {
	if Stamp != "" {
		return Stamp
	}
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
