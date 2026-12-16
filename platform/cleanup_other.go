//go:build !darwin || ios

package platform

// Cleanup removes what a helper that did not stop cleanly left in the
// system. Only macOS has such a thing (see darwin.go).
func Cleanup() {}
