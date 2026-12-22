package daemon

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Log passes what the helper reports on and keeps the newest of it for
// the apps (GET /v1/logs). It is kept in memory only, and says what the
// helper does (tunnels, networks, the server), never which sites are
// visited.
type Log struct {
	next func(string, ...any)

	mu sync.Mutex
	// lines is a ring: once full, at is the oldest one.
	lines []LogLine
	at    int
	seq   int64
}

// LogLine is one thing the helper reported.
type LogLine struct {
	// Seq is larger for a later line, also after the helper started
	// again.
	Seq  int64     `json:"seq"`
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

const (
	logMax     = 500
	logLineMax = 1000 // bytes
)

// NewLog keeps what is written to its Logf, and passes it to next (nil:
// nowhere).
func NewLog(next func(string, ...any)) *Log {
	return &Log{next: next, seq: time.Now().UnixMilli()}
}

// Logf adds a line.
func (l *Log) Logf(format string, args ...any) {
	if l.next != nil {
		l.next(format, args...)
	}
	text := strings.TrimSpace(fmt.Sprintf(format, args...))
	if len(text) > logLineMax {
		text = text[:logLineMax] + "…"
	}
	text = strings.ToValidUTF8(text, "")
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	line := LogLine{Seq: l.seq, Time: time.Now(), Text: text}
	if len(l.lines) < logMax {
		l.lines = append(l.lines, line)
		return
	}
	l.lines[l.at] = line
	l.at = (l.at + 1) % logMax
}

// After returns the lines later than seq, the oldest first.
func (l *Log) After(seq int64) []LogLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	if seq > l.seq {
		seq = 0 // of a helper before this one, whose clock was ahead
	}
	out := []LogLine{}
	for i := range l.lines {
		if line := l.lines[(l.at+i)%len(l.lines)]; line.Seq > seq {
			out = append(out, line)
		}
	}
	return out
}

// Logs is the daemon's log.
func (d *Daemon) Logs() *Log { return d.log }

// Logs is the log of the core that ran last.
func (o *Offline) Logs() *Log { return o.log }

// serve answers GET /v1/logs?after=SEQ.
func (l *Log) serve(w http.ResponseWriter, r *http.Request) {
	var after int64
	if s := r.URL.Query().Get("after"); s != "" {
		var err error
		if after, err = strconv.ParseInt(s, 10, 64); err != nil {
			fail(w, http.StatusBadRequest, "after must be a line's number")
			return
		}
	}
	writeJSON(w, l.After(after))
}
