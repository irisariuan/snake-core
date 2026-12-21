package ovpnsrv

import (
	"crypto/rand"
	"fmt"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func prepareDev() error { return nil }
func removeDev()        {}

// devLine: openvpn picks its data channel offload adapter (UDP) or a
// TAP-Windows6 one (devLines).
func devLine() string { return "dev tun" }

// ownInterface: an adapter openvpn uses; no other interface holds the
// clients' network (Apply checks).
func ownInterface(string) bool { return true }

func childAttr() *syscall.SysProcAttr { return nil }

// job ends openvpn with the helper: when the helper's process ends, its
// handle closes and the job's processes are ended.
var job struct {
	once sync.Once
	h    windows.Handle
	err  error
}

func killJob() (windows.Handle, error) {
	job.once.Do(func() {
		h, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			job.err = err
			return
		}
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
			windows.CloseHandle(h)
			job.err = err
			return
		}
		job.h = h
	})
	return job.h, job.err
}

// child is a running openvpn. It stops when its exit event is set
// (openvpn's --service option, made for programs that run it).
type child struct {
	cmd *exec.Cmd
	ev  windows.Handle
}

func newChild(bin, conf string) *child {
	c := &child{}
	var name string
	for range 3 {
		// Unguessable, and new: an event someone else made first
		// (CreateEvent then opens theirs) is not used.
		name = "snake-openvpn-exit-" + rand.Text()
		n, err := windows.UTF16PtrFromString(name)
		if err != nil {
			break
		}
		h, err := windows.CreateEvent(nil, 1, 0, n)
		if err == nil {
			c.ev = h
			break
		}
		if h != 0 {
			windows.CloseHandle(h)
		}
	}
	args := []string{"--config", conf}
	if c.ev != 0 {
		args = append(args, "--service", name, "0")
	}
	c.cmd = exec.Command(bin, args...)
	return c
}

// started puts openvpn in the job that ends it with the helper.
func (c *child) started() error {
	j, err := killJob()
	if err != nil {
		return fmt.Errorf("openvpn: job: %w", err)
	}
	p, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(c.cmd.Process.Pid))
	if err != nil {
		return fmt.Errorf("openvpn: job: %w", err)
	}
	defer windows.CloseHandle(p)
	if err := windows.AssignProcessToJobObject(j, p); err != nil {
		return fmt.Errorf("openvpn: job: %w", err)
	}
	return nil
}

func (c *child) terminate() {
	if c.ev != 0 {
		windows.SetEvent(c.ev)
	} else {
		c.cmd.Process.Kill()
	}
}

func (c *child) release() {
	if c.ev != 0 {
		windows.CloseHandle(c.ev)
		c.ev = 0
	}
}

// exeName is the program process pid runs ("": none).
func exeName(pid int) string {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(p)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(p, 0, &buf[0], &n); err != nil {
		return ""
	}
	return filepath.Base(windows.UTF16ToString(buf[:n]))
}
