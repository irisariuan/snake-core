//go:build windows

package daemon

import (
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// Listen opens the API's named pipe (path like \\.\pipe\snake). The
// system account and administrators may use it, and the user whose
// security identifier (S-1-5-21-...) is owner: the person's account,
// which the app passes when it installs the helper. An administrator's
// ordinary programs run without the administrators group, so the
// person's own identifier is what lets the app in.
func Listen(path, owner string) (net.Listener, error) {
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	if owner != "" {
		if _, err := windows.StringToSid(owner); err != nil {
			return nil, fmt.Errorf("socket owner %q is not a security identifier: %w", owner, err)
		}
		sddl += "(A;;GRGW;;;" + owner + ")"
	}
	return winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: sddl, InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10})
}
