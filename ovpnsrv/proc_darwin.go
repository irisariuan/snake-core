package ovpnsrv

import (
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// prepareDev: openvpn makes a new utun each time.
func prepareDev() error { return nil }
func removeDev() error  { return nil }

func devLine() string { return "dev utun" }

// ownInterface: openvpn's interface is a utun (and no other interface
// holds the clients' network: Apply checks).
func ownInterface(name string) bool { return strings.HasPrefix(name, "utun") }

// childAttr: macOS has no parent-death signal; a left-over openvpn is
// ended at the next start (its pid file).
func childAttr() *syscall.SysProcAttr { return nil }

// procID tells process pid apart from any other with that pid: its
// start time and program, as ps(1) shows them ("": none).
func procID(pid int) string {
	out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "lstart=,comm=").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
