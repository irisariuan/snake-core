//go:build !linux && !darwin && !windows

package tag

import (
	"context"
	"errors"
)

// Apply is not available on this system yet.
func Apply(ctx context.Context, network, address string, fd uintptr) error {
	if _, ok := From(ctx); ok {
		return errors.New("marking connections for the router is not supported on this system yet")
	}
	return nil
}
