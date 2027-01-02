package main

import (
	"io"
	"sync"
)

// logLimit is how large the log file of the installed service grows. Then it
// begins anew, and the one before stays beside it (".old"). A tunnel whose
// server is away writes about 2 MB a day, and the helper runs for months.
const logLimit = 4 << 20

// cappedLog writes to a file until limit, and then to the one that anew gives.
type cappedLog struct {
	mu   sync.Mutex
	w    io.Writer
	size int64 // of the file
	// limit is raised when there is no new file, so that not every line tries.
	limit int64
	// anew gives the new file; the one before, with an error, when it has to go
	// on; nil when there is none at all.
	anew func() (io.Writer, error)
}

func (l *cappedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size > 0 && l.size+int64(len(p)) > l.limit {
		switch w, err := l.anew(); {
		case err == nil:
			l.w, l.size, l.limit = w, 0, logLimit
		case w != nil:
			l.w, l.limit = w, l.size+logLimit
		default:
			l.w = io.Discard // the next line tries again
		}
	}
	n, err := l.w.Write(p)
	l.size += int64(n)
	return n, err
}
