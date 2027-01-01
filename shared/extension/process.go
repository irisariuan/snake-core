package extension

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
)

// Extensions in a process of their own. The helper writes questions to that
// process and reads the answers, each a frame:
//
//	length of the head, 4 bytes, big endian
//	length of the body, 4 bytes, plus 1; 0 is no body
//	head: a request or a response as JSON
//	body: the body of a message
//
// The process has a copy of the values that its scripts read (mirror): the
// helper sends an area before the first extension that has it, and again when
// something other than a script changed it. What scripts change comes back in
// a frame of its own, in the order in which they did it.
//
// The helper has all rights and the process none, so the helper believes
// nothing that comes back: lengths are limited, and Host checks the rest.

type request struct {
	Question uint64 `json:"q,omitempty"`
	ID       uint64 `json:"id,omitempty"` // of the extension
	Open     bool   `json:"open,omitempty"`
	Forget   bool   `json:"forget,omitempty"`
	Access   access `json:"access,omitzero"` // with Open
	// Fill puts the values of the body in place of those of an area, Drop
	// forgets it.
	Fill     *packedArea `json:"fill,omitempty"`
	Drop     string      `json:"drop,omitempty"`
	Once     bool        `json:"once,omitempty"`
	Code     string      `json:"code,omitempty"` // with Open and Once
	Function string      `json:"function,omitempty"`
	Head     []byte      `json:"head,omitempty"`
	Dry      bool        `json:"dry,omitempty"`
}

type response struct {
	Question uint64 `json:"q"`
	Head     []byte `json:"head,omitempty"`
	Log      string `json:"log,omitempty"` // see splitLog
	Err      *Error `json:"err,omitempty"`
	// Starts are the triggers it started.
	Starts []Start `json:"starts,omitempty"`
	Lost   lost    `json:"lost,omitempty"`
	// Did, without a Question, is what the extension ID wants to have done.
	Did *packedDeeds `json:"did,omitempty"`
	ID  uint64       `json:"id,omitempty"`
}

// The most bytes of a head: of a question, with CodeLimit or headLimit, and
// of an answer, with headLimit and a log, each with every byte escaped or in
// base64.
const (
	requestLimit  = 4 << 20
	responseLimit = 2 << 20
)

func writeFrame(w io.Writer, head any, body *string) error {
	h, err := json.Marshal(head)
	if err != nil {
		return err
	}
	var b string
	n := uint32(0)
	if body != nil {
		b, n = *body, uint32(len(*body))+1
	}
	frame := make([]byte, 8, 8+len(h)+len(b))
	binary.BigEndian.PutUint32(frame, uint32(len(h)))
	binary.BigEndian.PutUint32(frame[4:], n)
	_, err = w.Write(append(append(frame, h...), b...))
	return err
}

func readFrame(r io.Reader, head any, headLimit, bodyLimit int) (*string, error) {
	var sizes [8]byte
	if _, err := io.ReadFull(r, sizes[:]); err != nil {
		return nil, err
	}
	h, b := binary.BigEndian.Uint32(sizes[:]), binary.BigEndian.Uint32(sizes[4:])
	if int64(h) > int64(headLimit) || int64(b) > int64(bodyLimit)+1 {
		return nil, errors.New("extension: a frame is too long")
	}
	buf := make([]byte, h)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(buf, head); err != nil {
		return nil, err
	}
	if b == 0 {
		return nil, nil
	}
	buf = make([]byte, b-1)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	body := string(buf)
	return &body, nil
}

// Warm has the engine read what it needs from the disk, the time zone, while
// it can: a process that serves gives that right up.
func Warm() {
	NewLocal(Phone).look(job{Once: true, Code: "new Date().getTimezoneOffset()"})
}

// Serve is the process: it answers the questions from in on out, until in
// ends. The one who starts it has taken its rights away.
func Serve(in io.Reader, out io.Writer, limits Limits) error {
	l := NewLocal(limits)
	defer l.Close()
	var mu sync.Mutex // out
	m := &mirror{Stores: newStores(limits), tell: func(id uint64, d deeds) {
		head, body := packDeeds(d)
		mu.Lock()
		defer mu.Unlock()
		writeFrame(out, response{Did: head, ID: id}, body)
	}}
	l.from(m)
	r := bufio.NewReaderSize(in, 64<<10)
	for {
		var q request
		body, err := readFrame(r, &q, requestLimit, max(2*limits.Body, limits.Store))
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if q.Open {
			l.open(q.ID, q.Code, q.Access)
			continue
		}
		if q.Drop != "" {
			m.drop(q.Drop)
			continue
		}
		if q.Fill != nil {
			values, err := q.Fill.unpack(body)
			if err != nil {
				return err
			}
			m.put(q.Fill.Area, values, q.Fill.Gen)
			continue
		}
		if q.Forget {
			l.forget(q.ID)
			continue
		}
		answer := l.begin(job{ID: q.ID, Code: q.Code, Once: q.Once,
			question: question{Function: q.Function, Head: q.Head, Body: body, Dry: q.Dry}})
		go func() {
			a := answer()
			// After what others wrote that it may have read: see Host.changed.
			m.order.Lock()
			defer m.order.Unlock()
			mu.Lock()
			defer mu.Unlock()
			writeFrame(out, response{Question: q.Question, Head: a.Head, Log: strings.Join(a.Log, "\x00"), Err: a.Err, Starts: a.Starts, Lost: a.Lost}, a.Body)
		}()
	}
}

// Worker is a started process that runs Serve.
type Worker struct {
	In  io.WriteCloser
	Out io.Reader
	// Kill ends it at once and frees what it took. Called once.
	Kill func()
}

// Process runs extensions in another process, which it starts for the first
// question and again when it is gone.
type Process struct {
	limits Limits
	start  func() (Worker, error)
	on     interface { // set once, before all else
		backing
		all(area string) (map[string]string, uint64)
	}

	mu     sync.Mutex
	closed bool
	codes  map[uint64]coded
	live   *live
	// starting is closed when the start that goes on now is over.
	starting chan struct{}
	failed   time.Time // when one could not start, or never answered
	death    uint64    // what end that was, 0 if it could not start
}

// NewProcess makes an engine whose process start starts. The limits are the
// same as in the call of Serve there.
func NewProcess(limits Limits, start func() (Worker, error)) *Process {
	return &Process{limits: limits, start: start, codes: map[uint64]coded{}}
}

type coded struct {
	code   string
	access access
}

// live is one process.
type live struct {
	Worker
	p     *Process
	death uint64

	write sync.Mutex
	has   map[uint64]bool // the extensions it knows; under write
	areas map[string]bool // and the areas

	mu       sync.Mutex
	last     uint64
	waiting  map[uint64]pending
	answered bool
	gone     bool
}

type pending struct {
	out   chan reply // room for one
	hangs *time.Timer
}

const (
	// grace is how much longer than the process itself the helper waits for
	// an answer. A process that is later still hangs, and is ended.
	grace = 3 * time.Second
	// again is how long after a failed start the next one is tried.
	again = 10 * time.Second
)

// process gives the process, and starts it if it is not there. bad is the
// reply without one.
func (p *Process) process(over <-chan time.Time) (l *live, bad reply) {
	for {
		p.mu.Lock()
		switch {
		case p.closed, p.live == nil && !p.failed.IsZero() && time.Since(p.failed) < again:
			defer p.mu.Unlock()
			return nil, reply{Err: crashed(), death: p.death, innocent: p.death == 0}
		case p.live != nil:
			defer p.mu.Unlock()
			return p.live, reply{}
		}
		wait := p.starting
		if wait == nil {
			wait = make(chan struct{})
			p.starting = wait
			go p.begin(wait)
		}
		p.mu.Unlock()
		select {
		case <-wait:
		case <-over:
			return nil, late()
		}
	}
}

func (p *Process) begin(done chan struct{}) {
	w, err := p.start()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.starting = nil
	close(done)
	if err != nil {
		p.failed, p.death = time.Now(), 0
		return
	}
	if p.closed {
		go func() {
			w.In.Close()
			w.Kill()
		}()
		return
	}
	p.failed = time.Time{}
	p.live = &live{Worker: w, p: p, death: deaths.Add(1), has: map[uint64]bool{}, areas: map[string]bool{}, waiting: map[uint64]pending{}}
	go p.live.read(p.limits)
}

// end kills the process and answers whoever still waits.
func (l *live) end() {
	l.mu.Lock()
	if l.gone {
		l.mu.Unlock()
		return
	}
	l.gone = true
	waiting, answered := l.waiting, l.answered
	l.waiting = nil
	l.mu.Unlock()

	// Before another can be started.
	l.In.Close()
	l.Kill()
	l.p.mu.Lock()
	if l.p.live == l {
		l.p.live = nil
		if !answered {
			l.p.failed, l.p.death = time.Now(), l.death
		}
	}
	l.p.mu.Unlock()
	for _, w := range waiting {
		w.hangs.Stop()
		w.out <- reply{Err: crashed(), death: l.death}
	}
}

func (l *live) read(limits Limits) {
	defer l.end()
	r := bufio.NewReaderSize(l.Out, 64<<10)
	for {
		var a response
		body, err := readFrame(r, &a, responseLimit, max(2*limits.Body, limits.deeds()))
		if err != nil {
			return
		}
		if a.Did != nil {
			d, err := a.Did.unpack(body)
			if err != nil {
				return
			}
			// Under mu, so that nothing of it comes after its end: the next
			// one starts with the values as they are then.
			l.mu.Lock()
			if !l.gone {
				l.p.on.commit(a.ID, d)
			}
			l.mu.Unlock()
			continue
		}
		l.mu.Lock()
		w, ok := l.waiting[a.Question]
		delete(l.waiting, a.Question)
		l.answered = true
		l.mu.Unlock()
		if !ok {
			return // nobody asked this: it is not ours any more
		}
		w.hangs.Stop()
		w.out <- reply{Head: a.Head, Body: body, Log: splitLog(a.Log), Err: a.Err, Starts: a.Starts, Lost: a.Lost}
	}
}

// writes takes the right to write, and gives back what ends it. A process
// that reads nothing meanwhile is ended, whatever it has answered.
func (l *live) writes() func() {
	l.write.Lock()
	hangs := time.AfterFunc(grace, l.end)
	return func() {
		hangs.Stop()
		l.write.Unlock()
	}
}

// send asks the process. If that fails, the process is ended.
func (l *live) send(j job, wait time.Duration, out chan reply) {
	defer l.writes()()
	q := request{Once: j.Once, ID: j.ID, Function: j.Function, Head: j.Head, Dry: j.Dry}
	var code coded
	if j.Once {
		q.Code = j.Code
	} else {
		// Looked at here, as forget writes only after this.
		l.p.mu.Lock()
		c, ok := l.p.codes[j.ID]
		l.p.mu.Unlock()
		if !ok {
			out <- missing()
			return
		}
		code = c
	}
	l.mu.Lock()
	if l.gone {
		l.mu.Unlock()
		out <- reply{Err: crashed(), death: l.death}
		return
	}
	l.last++
	q.Question = l.last
	l.waiting[q.Question] = pending{out, time.AfterFunc(wait+grace, l.end)}
	l.mu.Unlock()
	if !j.Once && !l.has[j.ID] {
		l.has[j.ID] = true
		for _, area := range code.access.Stores {
			if !l.areas[area] {
				l.areas[area] = true
				if l.fill(area) != nil {
					go l.end()
					return
				}
			}
		}
		if writeFrame(l.In, request{Open: true, ID: j.ID, Code: code.code, Access: code.access}, nil) != nil {
			go l.end()
			return
		}
	}
	if writeFrame(l.In, q, j.Body) != nil {
		go l.end()
	}
}

// fill sends an area as it is now. l.write is held.
func (l *live) fill(area string) error {
	head, body := packArea(area, l.p.on.all)
	return writeFrame(l.In, request{Fill: head}, body)
}

func (p *Process) from(on backing) {
	p.on = on.(interface {
		backing
		all(area string) (map[string]string, uint64)
	})
}

func (p *Process) open(id uint64, code string, a access) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.codes[id] = coded{code, a}
}

func (p *Process) changed(area string) {
	p.mu.Lock()
	l := p.live
	p.mu.Unlock()
	if l == nil {
		return
	}
	go func() {
		defer l.writes()()
		if l.areas[area] && l.fill(area) != nil {
			go l.end()
		}
	}()
}

func (p *Process) ask(j job) reply {
	wait := j.wait(p.limits)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	l, bad := p.process(timer.C)
	if l == nil {
		return bad
	}
	out := make(chan reply, 1)
	// Not here, as a process that hangs reads nothing either.
	go l.send(j, wait, out)
	select {
	case r := <-out:
		return r
	case <-timer.C:
		return late()
	}
}

func (p *Process) forget(id uint64) {
	p.mu.Lock()
	delete(p.codes, id)
	l := p.live
	p.mu.Unlock()
	if l == nil {
		return
	}
	go func() {
		defer l.writes()()
		if l.has[id] {
			delete(l.has, id)
			writeFrame(l.In, request{Forget: true, ID: id}, nil)
		}
		for area := range l.areas {
			if !p.reads(area) {
				delete(l.areas, area)
				writeFrame(l.In, request{Drop: area}, nil)
			}
		}
	}()
}

// reads says whether any extension has the area.
func (p *Process) reads(area string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.codes {
		if c.access.reads(area) {
			return true
		}
	}
	return false
}

// Close ends the process.
func (p *Process) Close() {
	p.mu.Lock()
	p.closed = true
	l := p.live
	p.mu.Unlock()
	if l != nil {
		l.end()
	}
}
