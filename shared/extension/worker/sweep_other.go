//go:build !linux

package worker

import "errors"

// watched: what a worker starts cannot outlive it here, as it cannot start
// any.
type watched struct{}

func watch(string) (*watched, error) { return nil, nil }
func (*watched) ends()               {}
func (*watched) over()               {}

func sweep() error { return errors.New("nothing to end") }
