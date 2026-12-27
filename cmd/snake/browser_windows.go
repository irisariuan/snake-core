package main

import (
	"os"
	"strings"

	"github.com/irisariuan/snake-core/procinfo"
)

// browserProgram is the program that started this one. Chrome does it
// through cmd.exe.
func browserProgram() string {
	app, _ := procinfo.Process(uint32(os.Getppid()))
	if strings.EqualFold(app.Name(), "cmd.exe") && len(app.Parents) > 0 {
		return app.Parents[0]
	}
	return app.Path
}
