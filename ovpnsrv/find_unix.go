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

// trusted: run as root, p and every folder above it belong to root and
// no one else may change them (no Homebrew's, no user's copy). Not as
// root: openvpn runs with this user's rights anyway.
func trusted(p string) bool {
	if os.Geteuid() != 0 {
		return true
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	for {
		fi, err := os.Lstat(real)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return false
		}
		up := filepath.Dir(real)
		if up == real {
			return true
		}
		real = up
	}
}

// childEnv is openvpn's environment: no OpenSSL configuration (OpenSSL
// would read one, and the modules it names, from where it was built,
// such as a Homebrew folder its user may change, while openvpn is
// still root).
func childEnv() []string {
	return []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "OPENSSL_CONF=/dev/null"}
}
