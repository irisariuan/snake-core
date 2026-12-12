package procinfo

import "strings"

// isAppMain reports whether path is the main program of an app bundle
// (/Applications/Safari.app/Contents/MacOS/Safari), as opposed to a
// helper nested in one (an XPC service, an extension, a framework's
// tool, an app inside an app).
func isAppMain(path string) bool {
	const mid = ".app/Contents/MacOS/"
	i := strings.Index(path, mid)
	if i < 0 {
		return false
	}
	if strings.Contains(path[i+len(mid):], "/") {
		return false
	}
	for _, nested := range []string{".app/", ".xpc/", ".appex/", ".framework/"} {
		if strings.Contains(path[:i], nested) {
			return false
		}
	}
	return true
}

// cryptexRoots are where macOS keeps the files of apps that ship apart
// from the system volume (Safari). People know such an app by its
// place in /Applications; the running program reports the real one.
// Seen on macOS 26 (GitHub's macos-26 runner): Safari runs from
// /System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app.
var cryptexRoots = []string{
	"/System/Volumes/Preboot/Cryptexes/App/System/Applications/",
	"/System/Cryptexes/App/System/Applications/",
}

// tidy gives a program's path the way people see it.
func tidy(path string) string {
	for _, root := range cryptexRoots {
		if rest, ok := strings.CutPrefix(path, root); ok {
			return "/Applications/" + rest
		}
	}
	return path
}
