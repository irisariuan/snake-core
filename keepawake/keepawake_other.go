//go:build !darwin && !linux && !windows

package keepawake

import "errors"

func hold(string) (func(), <-chan struct{}, error) {
	return nil, nil, errors.New("keep awake: not on this system")
}
