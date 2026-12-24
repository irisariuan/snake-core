package worker

import "testing"

// allowed: Windows has no right of its own for using the network.
func allowed(what string) bool { return what == "connects" }

func tryMore(func(string, func() error)) {}

// leak: Go names the handles that a process inherits.
func leak(*testing.T) func() { return func() {} }
