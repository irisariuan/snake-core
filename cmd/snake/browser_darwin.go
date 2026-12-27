package main

import (
	"os"

	"github.com/irisariuan/snake-core/procinfo"
)

// browserProgram is the program that started this one.
func browserProgram() string {
	app, _ := procinfo.ByPID(os.Getppid())
	return app.Path
}
