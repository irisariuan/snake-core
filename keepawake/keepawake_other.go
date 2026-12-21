//go:build !darwin && !linux && !windows

package keepawake

import "errors"

func hold(string) (func(), error) { return nil, errors.New("keep awake: not on this system") }
