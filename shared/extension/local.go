package extension

import (
	"sync"
	"sync/atomic"
	"time"
)

// An Engine answers questions. Local does it here, Process in another
// process. Safe for use by several goroutines.
type Engine interface {
	// from says where the values are that scripts read, and who does what
	// they want. Called once, before all else.
	from(on backing)
	// open makes code known under a number that was not used before.
	open(id uint64, code string, a access)
	// changed says that something other than a script changed an area.
	changed(area string)
	// forget ends what runs of it. Questions to it fail from now on.
	forget(id uint64)
	// ask waits for the answer to one question, for at most j.wait().
	ask(j job) reply
	// Close ends everything. Questions after it get a Stopped.
	Close()
}

// job is a question to an extension.
type job struct {
	ID uint64
	question
	// Once is for a look at Code, which is not in use: it is loaded, asked
	// and forgotten. Without a Function the reply is an Info. ID is 0.
	Once bool
	Code string
}

// wait is how long the one who asks waits at most: for questions before this
// one, for the first run of the code, and for the answer. Several questions
// come at once when a page opens; most take microseconds.
func (j job) wait(l Limits) time.Duration {
	if j.Function == onTests {
		return runTime + 3*time.Second
	}
	if j.Once {
		return 2 * (l.Start + l.time(j.Function))
	}
	return l.Start + max(4*l.time(j.Function), 100*time.Millisecond)
}

// Local runs extensions in this process.
type Local struct {
	limits Limits
	on     backing

	mu     sync.Mutex
	closed bool
	all    map[uint64]*loaded
	once   chan struct{} // holds one for each look that runs
	tests  chan struct{} // the same for tests: they take long, and looks go on
}

// loaded is an extension with its two running scripts. Questions about
// messages go to the first and those about connections to the second: a slow
// message must not hold up connections.
type loaded struct {
	code   string
	access access
	run    [2]*runner // nil before the first question
}

// NewLocal makes an engine with these limits for each extension.
func NewLocal(limits Limits) *Local {
	return &Local{limits: limits, all: map[uint64]*loaded{}, once: make(chan struct{}, 2), tests: make(chan struct{}, 1)}
}

// runner is the goroutine of one script.
type runner struct {
	loaded *loaded
	commit func(deeds)
	on     backing
	jobs   chan waiting
	gone   chan struct{} // closed: no more questions
}

type waiting struct {
	question
	asked, until time.Time
	out          chan reply // room for one
}

func late() reply {
	return reply{Err: &Error{Kind: Busy, Message: "it is still busy with earlier questions"}}
}

func missing() reply {
	return reply{Err: &Error{Kind: Missing, Message: "there is no such extension"}}
}

// deaths numbers the ends of engines in this program.
var deaths atomic.Uint64

// kindOf is the place of a function in loaded.run.
func kindOf(function string) int {
	if function == OnConnection || function == OnCall {
		return 1
	}
	return 0
}

func (l *Local) from(on backing) { l.on = on }

func (l *Local) changed(string) {} // it reads the values where they are

func (l *Local) open(id uint64, code string, a access) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.all[id] = &loaded{code: code, access: a}
	}
}

func (l *Local) ask(j job) reply { return l.begin(j)() }

// begin hands the question in, before anything that comes later, and gives
// back what waits for the answer.
func (l *Local) begin(j job) func() reply {
	now := time.Now()
	wait := j.wait(l.limits)
	out := make(chan reply, 1)
	if !j.Once {
		r, bad := l.runner(j)
		if r == nil {
			return func() reply { return bad }
		}
		select {
		case r.jobs <- waiting{j.question, now, now.Add(wait), out}:
		default:
			return late
		}
	}
	return func() reply {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		if j.Once {
			room, do := l.once, l.look
			if j.Function == onTests {
				room, do = l.tests, func(j job) reply { return runTests(j.Code, *j.Body, l.limits) }
				select {
				case room <- struct{}{}:
				default: // they take too long to wait for
					return reply{Err: &Error{Kind: Busy, Message: "other tests are running: try again when they are done"}}
				}
			} else {
				select {
				case room <- struct{}{}:
				case <-timer.C:
					return late()
				}
			}
			go func() {
				defer func() { <-room }()
				out <- do(j)
			}()
		}
		select {
		case r := <-out:
			return r
		case <-timer.C:
			return late()
		}
	}
}

func (l *Local) runner(j job) (*runner, reply) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, reply{Err: crashed()}
	}
	e := l.all[j.ID]
	if e == nil {
		return nil, missing()
	}
	r := &e.run[kindOf(j.Function)]
	if *r == nil {
		*r = &runner{loaded: e, on: l.on, commit: func(d deeds) { l.on.commit(j.ID, d) }, jobs: make(chan waiting, 256), gone: make(chan struct{})}
		go (*r).run(l.limits)
	}
	return *r, reply{}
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
	// Why the code did not run the last time, and when that was known.
	var bad reply
	var when time.Time
	for {
		select {
		case <-r.gone:
			return
		default:
		}
		select {
		case <-r.gone:
			return
		case w := <-r.jobs:
			if s == nil && w.asked.Before(when) {
				w.out <- reply{Err: bad.Err, death: bad.death} // not once more for each that waits
				continue
			}
			if time.Now().After(w.until) {
				continue // nobody waits any more
			}
			var log []string
			var err *Error
			if s == nil {
				if s, log, err = load(r.loaded.code, limits, r.on, r.loaded.access); err != nil {
					bad, when = died(reply{Log: log, Err: err}), time.Now()
					w.out <- bad
					continue
				}
			}
			a := died(s.ask(w.question))
			a.Log = append(log, a.Log...)
			if !a.did.none() {
				r.commit(a.did) // before the answer: what comes next may count on it
			}
			w.out <- a
			if a.Err != nil && a.Err.Kind != Code && a.Err.Kind != Answer {
				end()
			}
		}
	}
}

func died(r reply) reply {
	if r.Err != nil && r.Err.Kind == Stopped {
		r.death = deaths.Add(1)
	}
	return r
}

func (l *Local) look(j job) reply {
	// All doors are open, but nothing is behind them.
	wishes, _ := Wishes(j.Code)
	s, log, err := load(j.Code, l.limits, nothing{}, accessOf("", wishes))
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

func (l *Local) forget(id uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.end(id)
}

func (l *Local) end(id uint64) {
	if e := l.all[id]; e != nil {
		for _, r := range e.run {
			if r != nil {
				close(r.gone)
			}
		}
		delete(l.all, id)
	}
}

// Close ends every script, one at work as soon as its time is over.
func (l *Local) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for id := range l.all {
		l.end(id)
	}
}
