//go:build windows

package main

import (
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// On Windows the helper is a service of the system account.
const (
	serviceName    = "SnakeHelper"
	serviceDisplay = "Snake Helper"
	serviceAbout   = "Routes this computer's connections by the Snake app's policies."
	defaultSocket  = `\\.\pipe\snake`
)

// dataDir is where the configuration (with tunnel keys) and the log
// live: %ProgramData%\Snake, which install closes to ordinary users.
func dataDir() string {
	return filepath.Join(knownFolder(windows.FOLDERID_ProgramData, "ProgramData"), "Snake")
}

// programDir is where install puts the helper: %ProgramFiles%\Snake,
// which only administrators can write to.
func programDir() string {
	return filepath.Join(knownFolder(windows.FOLDERID_ProgramFiles, "Program Files"), "Snake")
}

// knownFolder asks Windows for a folder. The program ends when Windows
// does not say: the environment's %ProgramData% and %ProgramFiles% can
// be set by the person who starts an elevated install.
func knownFolder(id *windows.KNOWNFOLDERID, name string) string {
	p, err := windows.KnownFolderPath(id, 0)
	if err != nil {
		log.Fatalf("snaked: Windows does not say where its %s folder is: %v", name, err)
	}
	return p
}

func defaultConfig() string { return filepath.Join(dataDir(), "client.json") }

func logPath() string { return filepath.Join(dataDir(), "snake.log") }

// A named pipe is gone when its listener closes.
func removeSocket(string) {}

// runService runs the helper under the service manager, when that is
// who started the process.
func runService(o options) (bool, error) {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false, nil
	}
	// A service has no console: the log goes to a file, started over
	// once it has grown large.
	if st, err := os.Stat(logPath()); err == nil && st.Size() > 4<<20 {
		os.Rename(logPath(), logPath()+".old")
	}
	if f, err := os.OpenFile(logPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(io.Writer(f))
		defer f.Close()
	}
	return true, svc.Run(serviceName, &service{o})
}

type service struct{ o options }

// pbtAPMResumeAutomatic: "Notifies applications that the system is
// resuming from sleep or hibernation" (Microsoft, PBT_APMRESUMEAUTOMATIC).
const pbtAPMResumeAutomatic = 0x12

func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	woke := make(chan struct{}, 1)
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- run(s.o, stop, func() { close(ready) }, woke) }()

	failed := func(err error) (bool, uint32) {
		if err == nil {
			err = errors.New("stopped by itself")
		}
		// A restart the app asked for ends the same way: the recovery
		// action starts the helper again.
		log.Printf("snaked: %v", err)
		// A service-specific exit code: the service manager counts it
		// as a failure and starts the helper again (see install).
		return true, 1
	}
	select {
	case <-ready:
	case err := <-done:
		return failed(err)
	}
	const accepts = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	for {
		select {
		case err := <-done:
			return failed(err)
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.PowerEvent:
				if c.EventType == pbtAPMResumeAutomatic {
					select {
					case woke <- struct{}{}:
					default:
					}
				}
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				close(stop)
				<-done
				return false, 0
			}
		}
	}
}
