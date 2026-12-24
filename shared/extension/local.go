package extension

import (
	"sync"
	"time"
)

// An Engine answers questions. Local does it here, Process in another
// process. Safe for use by several goroutines.
type Engine interface {
	// ask waits for the answer to one question, for at most j.wait().
	ask(j job) reply
	// forget ends what runs of an extension that is gone or has new code.
	forget(name string)
	// Close ends everything. Questions after it get a Stopped.
	Close()
}

// job is a question to one extension. The engine keeps the script loaded
// under Name and Code; other code under the same name replaces it.
type job struct {
	Name string
	Code string
	question
	// Once is for a look at code that is not in use: it is loaded, asked and
	// forgotten. Without a Function the reply is an Info.
	Once bool
}

// wait is how long the one who asks waits at most: for a question before
// this one, for the code's first run, and for the answer. Several questions
// come at once when a page opens, and most take microseconds.
func (j job) wait(l Limits) time.Duration {
	if j.Once {
		return 2*l.Start + 2*l.time(j.Function)
	}
	return max(4*l.time(j.Function), 100*time.Millisecond)
}

// Local runs extensions in this process.
type Local struct {
	limits Limits

	mu      sync.Mutex
	closed  bool
	running map[slot]*runner
	once    chan struct{} // holds one for each look that runs
}

// slot is one running script. Questions about connections and messages of
// one extension go to two: a slow message must not hold up connections.
type slot struct {
	name        string
	connections bool
}

// NewLocal makes an engine with these limits for each extension.
func NewLocal(limits Limits) *Local {
	return &Local{limits: limits, running: map[slot]*runner{}, once: make(chan struct{}, 2)}
}

// runner is the goroutine of one loaded script.
type runner struct {
	code string
	jobs chan waiting
	gone chan struct{} // closed: no more questions
}

type waiting struct {
	question
	until time.Time
	out   chan reply // room for one
}

func late() reply {
	return reply{Err: &Error{Kind: Busy, Message: "it is still busy with earlier questions"}}
}

func (l *Local) ask(j job) reply {
	wait := j.wait(l.limits)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	out := make(chan reply, 1)
	if j.Once {
		select {
		case l.once <- struct{}{}:
		case <-timer.C:
			return late()
		}
		go func() {
			defer func() { <-l.once }()
			out <- l.look(j)
		}()
	} else {
		r := l.runner(j)
		if r == nil {
			return reply{Err: crashed()}
		}
		select {
		case r.jobs <- waiting{j.question, time.Now().Add(wait), out}:
		default:
			return late()
		}
	}
	select {
	case r := <-out:
		return r
	case <-timer.C:
		return late()
	}
}

func (l *Local) runner(j job) *runner {
	at := slot{j.Name, j.Function == OnConnection}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	r := l.running[at]
	if r != nil && r.code == j.Code {
		return r
	}
	if r != nil {
		close(r.gone)
	}
	r = &runner{code: j.Code, jobs: make(chan waiting, 256), gone: make(chan struct{})}
	l.running[at] = r
	go r.run(l.limits)
	return r
}

// run answers questions one after the other. The script is loaded for the
// first one, and again after one that it did not survive.
func (r *runner) run(limits Limits) {
	var s *script
	end := func() {
		if s != nil {
			s.close()
			s = nil
		}
	}
	defer end()
	for {
		select {
		case <-r.gone:
			return
		case w := <-r.jobs:
			if time.Now().After(w.until) {
				continue // nobody waits any more
			}
			var log []string
			var err *Error
			if s == nil {
				if s, log, err = load(r.code, limits); err != nil {
					w.out <- reply{Log: log, Err: err}
					continue
				}
			}
			a := s.ask(w.question)
			a.Log = append(log, a.Log...)
			w.out <- a
			if a.Err != nil && a.Err.Kind != Code && a.Err.Kind != Answer {
				end()
			}
		}
	}
}

func (l *Local) look(j job) reply {
	s, log, err := load(j.Code, l.limits)
	if err != nil {
		return reply{Log: log, Err: err}
	}
	defer s.close()
	if j.Function == "" {
		return reply{Head: encode(s.info()), Log: log}
	}
	r := s.ask(j.question)
	r.Log = append(log, r.Log...)
	return r
}

func (l *Local) forget(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range []bool{true, false} {
		if r := l.running[slot{name, c}]; r != nil {
			close(r.gone)
			delete(l.running, slot{name, c})
		}
	}
}

// Close ends every script, one at work as soon as its time is over.
func (l *Local) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for at, r := range l.running {
		close(r.gone)
		delete(l.running, at)
	}
}
