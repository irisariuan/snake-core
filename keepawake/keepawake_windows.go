package keepawake

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32           = windows.NewLazySystemDLL("kernel32.dll")
	powerCreateRequest = kernel32.NewProc("PowerCreateRequest")
	powerSetRequest    = kernel32.NewProc("PowerSetRequest")
	powerClearRequest  = kernel32.NewProc("PowerClearRequest")
)

// REASON_CONTEXT with a simple string (minwinbase.h).
type reasonContext struct {
	version uint32
	flags   uint32
	reason  *uint16
}

const (
	powerRequestContextVersion      = 0
	powerRequestContextSimpleString = 0x1
	powerRequestSystemRequired      = 1 // POWER_REQUEST_TYPE
)

// hold makes a power request that the system stay on
// (PowerCreateRequest, PowerSetRequest with PowerRequestSystemRequired;
// Windows ends it when the person puts the computer to sleep).
func hold(why string) (func(), <-chan struct{}, error) {
	s, err := windows.UTF16PtrFromString(why)
	if err != nil {
		return nil, nil, fmt.Errorf("keep awake: %w", err)
	}
	rc := reasonContext{version: powerRequestContextVersion, flags: powerRequestContextSimpleString, reason: s}
	h, _, err := powerCreateRequest.Call(uintptr(unsafe.Pointer(&rc)))
	if windows.Handle(h) == windows.InvalidHandle {
		return nil, nil, fmt.Errorf("keep awake: %w", err)
	}
	if ok, _, err := powerSetRequest.Call(h, powerRequestSystemRequired); ok == 0 {
		windows.CloseHandle(windows.Handle(h))
		return nil, nil, fmt.Errorf("keep awake: %w", err)
	}
	return func() {
		powerClearRequest.Call(h, powerRequestSystemRequired)
		windows.CloseHandle(windows.Handle(h))
	}, nil, nil
}
