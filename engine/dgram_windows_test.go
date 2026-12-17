//go:build windows

package engine

import (
	"net"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWinsockDatagramErrs(t *testing.T) {
	for _, code := range []windows.Errno{windows.WSAEMSGSIZE, windows.WSAENOBUFS, windows.WSAEWOULDBLOCK} {
		err := &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("wsasend", code)}
		if !isDatagramWriteErr(err) {
			t.Errorf("isDatagramWriteErr(%v) = false; want true", err)
		}
	}
	err := &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("wsasend", windows.WSAECONNRESET)}
	if isDatagramWriteErr(err) {
		t.Errorf("isDatagramWriteErr(%v) = true; want false", err)
	}
}
