//go:build windows

package engine

import "golang.org/x/sys/windows"

// platformDatagramErrs are the Winsock codes for a per-datagram write
// failure. On Windows, syscall.EMSGSIZE, ENOBUFS and EAGAIN are values Go
// invents (APPLICATION_ERROR + n) and a socket never returns them, and
// the message text comes from FormatMessage in the system language, so
// neither the errno check nor the text check catches a real Winsock
// error. Meanings from Microsoft's "Windows Sockets Error Codes":
//   - WSAEMSGSIZE (10040): datagram larger than a buffer or network limit
//   - WSAENOBUFS (10055): no buffer space, or a queue was full
//   - WSAEWOULDBLOCK (10035): nonfatal, retry later
var platformDatagramErrs = []error{windows.WSAEMSGSIZE, windows.WSAENOBUFS, windows.WSAEWOULDBLOCK}

// platformNoRouteErrs are the Winsock codes of isNoRoute, for the same
// reason.
var platformNoRouteErrs = []error{windows.WSAENETUNREACH, windows.WSAEHOSTUNREACH, windows.WSAEADDRNOTAVAIL}
