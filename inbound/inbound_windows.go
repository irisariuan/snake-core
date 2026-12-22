package inbound

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// set removes the rules of each name and adds rules again with netsh
// advfirewall firewall (Microsoft: "netsh advfirewall"; "Use netsh
// advfirewall firewall context instead of netsh firewall context"): an
// inbound allow rule for the program on its ports, in every profile.
func set(names []string, rules []Rule) error {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	netsh := filepath.Join(sys, "netsh.exe")
	var errs []error
	for _, n := range names {
		// No rule of the name is not an error worth reporting.
		run(netsh, "advfirewall firewall delete rule name="+quote(n))
	}
	for _, r := range rules {
		if len(r.Ports) == 0 && !r.Any {
			continue
		}
		ports := make([]string, len(r.Ports))
		for i, p := range r.Ports {
			ports[i] = strconv.Itoa(p)
		}
		proto := "UDP"
		if r.TCP {
			proto = "TCP"
		}
		to := " protocol=" + proto + " localport=" + strings.Join(ports, ",")
		if r.Any {
			to = " protocol=any"
		}
		out, err := run(netsh, "advfirewall firewall add rule name="+quote(r.Name)+
			" dir=in action=allow enable=yes profile=any program="+quote(longPath(r.Program))+
			to+ips(" remoteip=", r.RemoteIP)+ips(" localip=", r.LocalIP))
		if err != nil {
			errs = append(errs, fmt.Errorf("firewall rule %q: %v: %s", r.Name, err, strings.TrimSpace(string(out))))
		}
	}
	return errors.Join(errs...)
}

// has: netsh ends with an error when no rule matches.
func has(name string) bool {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return false
	}
	_, err = run(filepath.Join(sys, "netsh.exe"), "advfirewall firewall show rule name="+quote(name))
	return err == nil
}

// run runs netsh with args as written: netsh reads name="a b" itself,
// which Go's own quoting of whole arguments would not give.
func run(netsh, args string) ([]byte, error) {
	cmd := exec.Command(netsh)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + netsh + `" ` + args, HideWindow: true}
	return cmd.CombinedOutput()
}

// longPath is p without short (8.3) names such as RUNNER~1, which netsh
// does not find ("The application name could not be resolved").
func longPath(p string) string {
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return p
	}
	return windows.UTF16ToString(buf[:n])
}

// quote puts s in double quotes; names and paths here hold none.
func quote(s string) string { return `"` + strings.ReplaceAll(s, `"`, "") + `"` }

func ips(what, ip string) string {
	if ip == "" {
		return ""
	}
	return what + strings.ReplaceAll(ip, " ", "")
}
