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
		if len(r.Ports) == 0 {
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
		out, err := run(netsh, "advfirewall firewall add rule name="+quote(r.Name)+
			" dir=in action=allow enable=yes profile=any program="+quote(r.Program)+
			" protocol="+proto+" localport="+strings.Join(ports, ",")+remote(r.RemoteIP))
		if err != nil {
			errs = append(errs, fmt.Errorf("firewall rule %q: %v: %s", r.Name, err, strings.TrimSpace(string(out))))
		}
	}
	return errors.Join(errs...)
}

// run runs netsh with args as written: netsh reads name="a b" itself,
// which Go's own quoting of whole arguments would not give.
func run(netsh, args string) ([]byte, error) {
	cmd := exec.Command(netsh)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + netsh + `" ` + args, HideWindow: true}
	return cmd.CombinedOutput()
}

// quote puts s in double quotes; names and paths here hold none.
func quote(s string) string { return `"` + strings.ReplaceAll(s, `"`, "") + `"` }

func remote(ip string) string {
	if ip == "" {
		return ""
	}
	return " remoteip=" + strings.ReplaceAll(ip, " ", "")
}
