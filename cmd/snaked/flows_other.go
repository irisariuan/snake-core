//go:build !darwin

package main

import "github.com/irisariuan/snake-core/daemon"

func serveFlows(*daemon.Switch) func() { return func() {} }
