//go:build !linux

package worker

import "errors"

// watch: what a worker starts cannot outlive it here, as it cannot start any.
func watch(string) (over func()) { return func() {} }

func sweep() error { return errors.New("nothing to end") }
