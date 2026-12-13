//go:build !darwin && !windows

package main

import "errors"

func install(args []string) error {
	return errors.New("install is not available on this system yet")
}

func uninstall(args []string) error {
	return errors.New("uninstall is not available on this system yet")
}
