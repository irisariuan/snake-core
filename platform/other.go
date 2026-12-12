//go:build (!linux && !darwin && !windows) || ios

package platform

import "errors"

// Open is not implemented on this platform yet.
func Open(string) (System, error) { return nil, errors.New("this platform is not supported yet") }
