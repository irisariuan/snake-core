//go:build !windows

package ovpnsrv

import "os/user"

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
