//go:build !darwin && !linux && !windows

package keepawake

func hold(string) (func(), <-chan struct{}, error) { return nil, nil, ErrCannot }
