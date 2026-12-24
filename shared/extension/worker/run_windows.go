package worker

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// memoryLimit is the most memory of the whole process.
const memoryLimit = 1 << 30

var createRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// disableMaxPrivilege takes all privileges out of a token but the one to go
// through folders (CreateRestrictedToken).
const disableMaxPrivilege = 0x1

// lacks: there is one way only.
func lacks(error) bool { return false }

func ways() []func(*exec.Cmd) (started, error) {
	return []func(*exec.Cmd) (started, error){restricted}
}

// restricted has cmd run with a token that is worth nothing: the helper's
// own, without its administrators and its privileges, of low integrity, and
// restricted to what everyone may do. It cannot start another process, and
// ends with the helper.
func restricted(cmd *exec.Cmd) (started, error) {
	token, err := restrictedToken()
	if err != nil {
		return started{}, err
	}
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		token.Close()
		return started{}, err
	}
	cmd.Dir = dir // it may not open the helper's
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(token), HideWindow: true, CreationFlags: windows.DETACHED_PROCESS}
	job, err := newJob()
	if err != nil {
		token.Close()
		return started{}, err
	}
	return started{
		// It waits for its first question until this is done, and runs no
		// script before.
		begun: func(pid int) error {
			h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
			if err != nil {
				return err
			}
			defer windows.CloseHandle(h)
			return windows.AssignProcessToJobObject(job, h)
		},
		free: func() {
			windows.CloseHandle(job)
			token.Close()
		},
	}, nil
}

func restrictedToken() (windows.Token, error) {
	var own, out windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT, &own); err != nil {
		return 0, err
	}
	defer own.Close()
	sids := func(kinds ...windows.WELL_KNOWN_SID_TYPE) (list []windows.SIDAndAttributes, err error) {
		for _, k := range kinds {
			s, err := windows.CreateWellKnownSid(k)
			if err != nil {
				return nil, err
			}
			list = append(list, windows.SIDAndAttributes{Sid: s})
		}
		return list, nil
	}
	off, err := sids(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return 0, err
	}
	// What the token may do is what these may do, and only if the helper may
	// too.
	only, err := sids(windows.WinRestrictedCodeSid, windows.WinWorldSid, windows.WinBuiltinUsersSid)
	if err != nil {
		return 0, err
	}
	if ok, _, err := createRestrictedToken.Call(uintptr(own), disableMaxPrivilege, uintptr(len(off)), uintptr(unsafe.Pointer(&off[0])),
		0, 0, uintptr(len(only)), uintptr(unsafe.Pointer(&only[0])), uintptr(unsafe.Pointer(&out))); ok == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", err)
	}
	low, err := windows.CreateWellKnownSid(windows.WinLowLabelSid)
	if err != nil {
		out.Close()
		return 0, err
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: low, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(out, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		out.Close()
		return 0, fmt.Errorf("SetTokenInformation: %w", err)
	}
	return out, nil
}

func newJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var l windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	l.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
	l.BasicLimitInformation.ActiveProcessLimit = 1
	l.ProcessMemoryLimit = memoryLimit
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&l)), uint32(unsafe.Sizeof(l))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}
