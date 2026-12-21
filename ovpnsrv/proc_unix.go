//go:build !windows

package ovpnsrv

import (
	"os/exec"
	"syscall"
)

// child is a running openvpn.
type child struct{ cmd *exec.Cmd }

func newChild(bin, conf string) *child {
	cmd := exec.Command(bin, "--config", conf)
	cmd.SysProcAttr = childAttr()
	cmd.Env = childEnv()
	return &child{cmd: cmd}
}

// started: nothing more to do once it runs.
func (c *child) started() error { return nil }

// terminate asks openvpn to stop (it tells UDP clients first).
func (c *child) terminate() { c.cmd.Process.Signal(syscall.SIGTERM) }

func (c *child) release() {}
