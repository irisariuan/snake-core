package main

import (
	"io"
	"os"
)

// serviceLog: runService sets the log up itself.
func serviceLog() io.Writer { return nil }

// fileLog writes the log to the file at path, which stays small.
func fileLog(path string) (io.Writer, error) {
	open := func() (*os.File, error) {
		return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	}
	f, err := open()
	if err != nil {
		return nil, err
	}
	l := &cappedLog{w: f, limit: logLimit}
	if st, err := f.Stat(); err == nil {
		l.size = st.Size()
	}
	l.anew = func() (io.Writer, error) {
		f.Close() // Windows renames no file that is open
		renamed := os.Rename(path, path+".old")
		next, err := open()
		if err != nil {
			return io.Discard, err // tried again after as much as fits one
		}
		f = next
		return f, renamed
	}
	return l, nil
}
