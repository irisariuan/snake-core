//go:build !windows

package engine

// platformDatagramErrs adds nothing here: syscall.EMSGSIZE, ENOBUFS and
// EAGAIN are the real codes the socket returns.
var platformDatagramErrs []error

// platformNoRouteErrs: the same holds for isNoRoute.
var platformNoRouteErrs []error
