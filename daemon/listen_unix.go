//go:build !windows

package daemon

import (
	"fmt"
	"net"
	"os"
	"strconv"
)

// Listen opens the API's unix socket, usable only by the user whose
// numeric id is owner (the person's account; the daemon itself runs as
// root). An empty owner leaves it to root.
func Listen(path, owner string) (net.Listener, error) {
	uid := -1
	if owner != "" {
		var err error
		if uid, err = strconv.Atoi(owner); err != nil {
			return nil, fmt.Errorf("socket owner %q is not a user id", owner)
		}
	}
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	if uid >= 0 {
		if err := os.Chown(path, uid, -1); err != nil {
			ln.Close()
			return nil, err
		}
	}
	return ln, nil
}
