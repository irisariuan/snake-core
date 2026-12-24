package worker

import (
	"errors"

	"golang.org/x/sys/windows"
)

// drop makes sure that whoever started this process has taken its rights away
// (restricted): there is nothing left to give up here.
func drop(bool) error {
	if restricted, err := windows.GetCurrentProcessToken().IsRestricted(); err != nil {
		return err
	} else if !restricted {
		return errors.New("the process was started with all rights")
	}
	return nil
}
