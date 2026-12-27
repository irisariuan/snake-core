//go:build !darwin && !windows

package main

// browserProgram: rules for apps work on the Mac and Windows only.
func browserProgram() string { return "" }
