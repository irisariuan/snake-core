package main

import (
	"errors"
	"flag"
	"fmt"
	"github.com/irisariuan/snake-core/platform"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// On macOS the helper installs itself as a launch daemon: a copy of
// the program in /Library/PrivilegedHelperTools and a job description
// in /Library/LaunchDaemons, which launchd starts at boot as root and
// restarts when it stops. (Apple's own registration, SMAppService,
// needs a signature a free developer account cannot make.)
const (
	label      = "com.ariuan.snake.helper"
	installBin = "/Library/PrivilegedHelperTools/" + label
	// The openvpn program for the OpenVPN server, when the app carries
	// one next to the helper (ovpnsrv.Find looks here).
	installOpenVPN = installBin + ".openvpn"
	installJob     = "/Library/LaunchDaemons/" + label + ".plist"
	installLog     = "/var/log/snake.log"
	configDir      = "/etc/snake"
	socketPath     = "/var/run/snake.sock"
)

func install(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	owner := fs.Int("socket-owner", -1, "user id allowed to control the helper")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("install needs root")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// Stop a version that is already installed; an error means there was none.
	exec.Command("launchctl", "bootout", "system/"+label).Run()
	waitGone(socketPath, 5*time.Second)
	waitUnloaded()

	if err := os.MkdirAll(filepath.Dir(installBin), 0o755); err != nil {
		return err
	}
	if err := copyFile(self, installBin, 0o755); err != nil {
		return err
	}
	// The app's openvpn, for the OpenVPN server, goes beside the helper
	// (ovpnsrv.Find). Without it, or when it cannot be copied, the
	// helper still runs; only the OpenVPN server says why it cannot
	// start. An older copy is not kept.
	if ovpn := filepath.Join(filepath.Dir(self), "openvpn"); regularFile(ovpn) {
		if err := copyFile(ovpn, installOpenVPN, 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "snaked: openvpn:", err)
			os.Remove(installOpenVPN)
		}
	} else {
		os.Remove(installOpenVPN)
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(installJob, []byte(jobPlist(*owner)), 0o644); err != nil {
		return err
	}
	// launchd refuses job files that others could change.
	os.Chown(installJob, 0, 0)
	os.Chown(installBin, 0, 0)
	if out, err := exec.Command("launchctl", "bootstrap", "system", installJob).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(string(out)))
	}
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if _, err := os.Stat(socketPath); err == nil {
			fmt.Println("installed and running")
			return nil
		}
	}
	tail, _ := os.ReadFile(installLog)
	if len(tail) > 2000 {
		tail = tail[len(tail)-2000:]
	}
	return fmt.Errorf("installed, but the helper did not start: %s", strings.TrimSpace(string(tail)))
}

func uninstall(args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall needs root")
	}
	out, err := exec.Command("launchctl", "bootout", "system/"+label).CombinedOutput()
	_, statErr := os.Stat(installJob)
	if err != nil && statErr == nil {
		// Installed but could not be stopped: say so, and still remove
		// the files so it does not come back at the next start.
		fmt.Fprintf(os.Stderr, "launchctl bootout: %v: %s\n", err, strings.TrimSpace(string(out)))
	}
	waitGone(socketPath, 10*time.Second)
	waitUnloaded()
	platform.Cleanup()
	os.Remove(installJob)
	os.Remove(installBin)
	os.Remove(installOpenVPN)
	os.Remove(installOpenVPN + ".new")
	os.Remove(socketPath)
	os.Remove(flowSocket)
	// The configuration (with tunnel keys) stays in /etc/snake.
	fmt.Println("removed")
	return nil
}

// serviceLog is the log file that launchd opened for the installed service,
// kept small. nil: this one was started some other way.
func serviceLog() io.Writer { return capLog(os.Stderr, installLog) }

func jobPlist(owner int) string {
	args := []string{installBin, "-config", configDir + "/client.json", "-socket", socketPath}
	if owner >= 0 {
		args = append(args, "-socket-owner", strconv.Itoa(owner))
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + label + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range args {
		b.WriteString("\t\t<string>" + a + "</string>\n")
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>` + installLog + `</string>
	<key>StandardErrorPath</key>
	<string>` + installLog + `</string>
</dict>
</plist>
`)
	return b.String()
}

// regularFile: path is a file, not a link.
func regularFile(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

func copyFile(from, to string, mode os.FileMode) error {
	// Not through a link, and only a file (checked on what was opened).
	in, err := os.OpenFile(from, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil {
		return err
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", from)
	}
	tmp := to + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, to)
}

// waitUnloaded: launchd forgets a job a moment after its process has
// gone, and refuses to load it again before that ("Bootstrap failed: 5",
// seen on macOS 26).
func waitUnloaded() {
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if exec.Command("launchctl", "print", "system/"+label).Run() != nil {
			return
		}
	}
}

func waitGone(path string, max time.Duration) {
	for end := time.Now().Add(max); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(path); err != nil {
			return
		}
	}
}
