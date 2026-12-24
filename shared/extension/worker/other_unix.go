//go:build unix && !linux && !darwin

package worker

import (
	"errors"
	"os/exec"
)

func ways() []func(*exec.Cmd) (started, error) { return nil }

func prepare() {}

func empty() error { return errors.New("not made for this system") }
