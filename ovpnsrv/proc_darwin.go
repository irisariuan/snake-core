package ovpnsrv

import (
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// prepareDev: openvpn makes a new utun each time.
func prepareDev() error { return nil }
func removeDev()        {}

func devLine() string { return "dev utun" }

// ownInterface: openvpn's interface is a utun (and no other interface
// holds the clients' network: Apply checks).
func ownInterface(name string) bool { return strings.HasPrefix(name, "utun") }

// childAttr: macOS has no parent-death signal; a left-over openvpn is
// ended at the next start (its pid file).
func childAttr() *syscall.SysProcAttr { return nil }

// exeName is the program process pid runs ("": none).
func exeName(pid int) string {
	out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(out))
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	return s
}
