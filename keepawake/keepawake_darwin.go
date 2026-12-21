package keepawake

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// hold runs the system's caffeinate for this process: -i stops idle
// sleep, -s system sleep while on mains power, and -w ends it when this
// process ends, even if it is killed (caffeinate(8), Apple's
// PowerManagement sources).
func hold(string) (func(), <-chan struct{}, error) {
	cmd := exec.Command("/usr/bin/caffeinate", "-i", "-s", "-w", strconv.Itoa(os.Getpid()))
	var out strings.Builder
	cmd.Stderr = &out
	gone, err := started(cmd, out.String)
	if err != nil {
		return nil, nil, err
	}
	return func() { cmd.Process.Kill() }, gone, nil
}
