//go:build !darwin && !windows

package main

import (
	"errors"
	"io"
)

// serviceLog: no service is installed here, so there is no log file.
func serviceLog() io.Writer { return nil }

func install(args []string) error {
	return errors.New("install is not available on this system yet")
}

func uninstall(args []string) error {
	return errors.New("uninstall is not available on this system yet")
}
