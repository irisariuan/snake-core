//go:build darwin

package main

import (
	"fmt"

	"github.com/irisariuan/snake-core/procinfo"
)

// procs prints every process: pid, parent, coalitions, path.
func procs() {
	for _, p := range procinfo.Table() {
		fmt.Printf("%d %d r%d j%d %s\n", p.PID, p.PPID, p.Resource, p.Jetsam, p.Path)
	}
}
