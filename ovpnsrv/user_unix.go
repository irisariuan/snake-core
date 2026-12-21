//go:build !windows

package ovpnsrv

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
)

// dropTo is the user and group openvpn runs as once it has its
// interface: nobody, and the group of that name the system has.
func dropTo() (string, string) {
	if _, err := user.Lookup("nobody"); err != nil {
		return "", ""
	}
	for _, g := range []string{"nogroup", "nobody"} {
		if _, err := user.LookupGroup(g); err == nil {
			return "nobody", g
		}
	}
	return "nobody", ""
}

// trustDir makes dir a directory only root may change: anything else
// there (a link, someone else's directory) is removed first, so root
// never writes through it and nobody else can put a client's file in.
func trustDir(dir string) error {
	// The folder it is in must be root's too, or someone else could move
	// it away and put another in its place.
	if p := filepath.Dir(dir); !rootOnly(p) && !sticky(p) {
		return fmt.Errorf("openvpn: %s may be changed by others than root", filepath.Dir(dir))
	}
	fi, err := os.Lstat(dir)
	if err == nil {
		if fi.IsDir() && rootOnly(dir) {
			return nil
		}
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	return os.Chmod(dir, 0o755) // past the umask
}

// rootOnly: path is a directory (not a link) owned by root that no one
// else may write to.
func rootOnly(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}

// sticky: path is a directory where only an entry's owner may move or
// remove it (like /tmp).
func sticky(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.IsDir() && fi.Mode()&os.ModeSticky != 0
}
