//go:build !windows

package ovpnsrv

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
)

// findPlaces: beside the helper (the installed Mac helper's name plus
// ".openvpn", where snaked install copies the app's; an openvpn folder
// or file beside it), then on Linux the system's package.
func findPlaces() []string {
	var try []string
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		try = append(try, exe+".openvpn", filepath.Join(d, "openvpn", "openvpn"), filepath.Join(d, "openvpn"))
	}
	if runtime.GOOS == "linux" {
		if p, err := exec.LookPath("openvpn"); err == nil {
			try = append(try, p)
		}
		try = append(try, "/usr/sbin/openvpn", "/usr/local/sbin/openvpn")
	}
	return try
}

// trusted: p is a file; run as root, the file it names and every
// folder above it belong to root and no one else may change them (no
// Homebrew's, no user's copy). real is that file's own path (links
// followed), the one to run, so no link checked here can change
// before it runs. Not as root: openvpn runs with this user's rights
// anyway.
func trusted(p string) (real string, ok bool) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", false
	}
	if real, err = filepath.Abs(real); err != nil {
		return "", false
	}
	if fi, err := os.Stat(real); err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	if os.Geteuid() != 0 {
		return real, true
	}
	for at := real; ; {
		fi, err := os.Lstat(at)
		if err != nil {
			return "", false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return "", false
		}
		up := filepath.Dir(at)
		if up == at {
			return real, true
		}
		at = up
	}
}

// childEnv is openvpn's environment: a fixed PATH and, on macOS, no
// OpenSSL configuration. The Mac openvpn carries Homebrew's OpenSSL,
// which would read its configuration, and the modules that names, from
// a Homebrew folder its user may change, while openvpn is still root.
// Linux's openvpn keeps the system's own (root's) OpenSSL policy.
func childEnv() []string {
	env := []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	if runtime.GOOS == "darwin" {
		env = append(env, "OPENSSL_CONF=/dev/null")
	}
	return env
}
