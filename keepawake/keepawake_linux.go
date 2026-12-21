package keepawake

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// hold takes a systemd inhibitor lock (systemd-inhibit(1): block idle
// and sleep; privileged users may still override it) for as long as a
// tail that ends with this process runs, so the lock goes with this
// process even if it is killed.
func hold(why string) (func(), error) {
	inhibit := ""
	for _, p := range []string{"/usr/bin/systemd-inhibit", "/bin/systemd-inhibit"} {
		if _, err := os.Stat(p); err == nil {
			inhibit = p
			break
		}
	}
	if inhibit == "" {
		return nil, errors.New("keep awake: no systemd-inhibit on this system")
	}
	tail := "/usr/bin/tail"
	if _, err := os.Stat(tail); err != nil {
		tail = "/bin/tail"
	}
	cmd := exec.Command(inhibit, "--what=sleep:idle", "--who=Snake", "--why="+why, "--mode=block",
		tail, "--pid="+strconv.Itoa(os.Getpid()), "-f", "/dev/null")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	var out strings.Builder
	cmd.Stderr = &out
	if err := started(cmd, out.String); err != nil {
		return nil, err
	}
	return func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }, nil
}
