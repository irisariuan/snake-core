package ovpnsrv

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// linuxDev is openvpn's interface on Linux.
const linuxDev = "snakeovpn"

// prepareDev makes openvpn's interface before openvpn starts, without
// forwarding: until the helper forwards it into the capture (and its
// rules refuse the rest), nothing from the clients is routed anywhere,
// even where conf/default/forwarding is 1. A left-over one (with old
// addresses, or another kind of interface) goes first.
func prepareDev() error {
	if err := removeDev(); err != nil {
		return err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("openvpn: /dev/net/tun: %w", err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(linuxDev)
	if err != nil {
		return err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		return fmt.Errorf("openvpn: make %s: %w", linuxDev, err)
	}
	if err := unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1); err != nil {
		return fmt.Errorf("openvpn: keep %s: %w", linuxDev, err)
	}
	if err := os.WriteFile(filepath.Join("/proc/sys/net/ipv4/conf", linuxDev, "forwarding"), []byte("0"), 0o644); err != nil {
		unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 0) // goes with fd
		return fmt.Errorf("openvpn: %s forwarding off: %w", linuxDev, err)
	}
	return nil
}

// removeDev removes openvpn's interface (after openvpn has gone): a
// tun stops being kept; another kind (data channel offload's) is
// deleted with ip(8).
func removeDev() error {
	if _, err := net.InterfaceByName(linuxDev); err != nil {
		return nil
	}
	if fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0); err == nil {
		if ifr, err := unix.NewIfreq(linuxDev); err == nil {
			ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
			if unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr) == nil {
				unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 0)
			}
		}
		unix.Close(fd) // the last holder: the interface goes
	}
	if _, err := net.InterfaceByName(linuxDev); err != nil {
		return nil
	}
	if out, err := exec.Command("ip", "link", "delete", linuxDev).CombinedOutput(); err != nil {
		return fmt.Errorf("openvpn: remove %s: %v: %s", linuxDev, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// devLine names the interface.
func devLine() string { return "dev " + linuxDev }

// ownInterface: on Linux, only the interface made for openvpn.
func ownInterface(name string) bool { return name == linuxDev }

// childAttr ends openvpn if the helper ends before openvpn drops root
// (the kernel clears the signal when it does: commit_creds in
// kernel/cred.c); after that the pid file ends a left-over openvpn
// (Apply). The signal comes when the thread that started openvpn ends:
// once keeps that thread until openvpn ends.
func childAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}

// procID tells process pid apart from any other with that pid, before
// or after: this boot, its start time, its program ("": none).
func procID(pid int) string {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	// After the name (which may hold spaces and parentheses): field 3
	// on; the start time is field 22 (proc_pid_stat(5)).
	i := strings.LastIndexByte(string(stat), ')')
	if i < 0 {
		return ""
	}
	f := strings.Fields(string(stat)[i+1:])
	if len(f) < 20 {
		return ""
	}
	return strings.TrimSpace(string(boot)) + " " + f[19] + " " + strings.TrimSuffix(exe, " (deleted)")
}
