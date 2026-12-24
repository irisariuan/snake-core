package extension

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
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
// The helper has all rights and the process none, so the helper believes
// nothing that comes back: lengths are limited, and Host checks the rest.

type request struct {
	ID       uint64 `json:"id"`
	Forget   bool   `json:"forget,omitempty"`
	Name     string `json:"name"`
	Code     string `json:"code,omitempty"` // only what the process does not have yet
	Known    bool   `json:"known,omitempty"`
	Once     bool   `json:"once,omitempty"`
	Function string `json:"function,omitempty"`
	Head     []byte `json:"head,omitempty"`
}

type response struct {
	ID   uint64   `json:"id"`
	Head []byte   `json:"head,omitempty"`
	Log  []string `json:"log,omitempty"`
	Err  *Error   `json:"err,omitempty"`
}

// frameLimit is the most bytes of a head. JSON of headLimit and CodeLimit,
// with every byte escaped or in base64, fits.
const frameLimit = 4 << 20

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

func readFrame(r io.Reader, head any, bodyLimit int) (*string, error) {
	var sizes [8]byte
	if _, err := io.ReadFull(r, sizes[:]); err != nil {
		return nil, err
	}
	h, b := binary.BigEndian.Uint32(sizes[:]), binary.BigEndian.Uint32(sizes[4:])
	if h > frameLimit || int64(b) > int64(bodyLimit)+1 {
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

// Serve is the process: it answers the questions from in on out, until in
// ends. The one who starts it has taken its rights away.
func Serve(in io.Reader, out io.Writer, limits Limits) error {
	l := NewLocal(limits)
	defer l.Close()
	codes := map[string]string{}
	var mu sync.Mutex // out
	r := bufio.NewReaderSize(in, 64<<10)
	for {
		var q request
		body, err := readFrame(r, &q, 2*limits.Body)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if q.Forget {
			delete(codes, q.Name)
			l.forget(q.Name)
			continue
		}
		code := q.Code
		if q.Known {
			code = codes[q.Name]
		} else if !q.Once {
			codes[q.Name] = code
		}
		go func() {
			a := l.ask(job{Name: q.Name, Code: code, Once: q.Once,
				question: question{Function: q.Function, Head: q.Head, Body: body}})
			mu.Lock()
			defer mu.Unlock()
			writeFrame(out, response{ID: q.ID, Head: a.Head, Log: a.Log, Err: a.Err}, a.Body)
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

	mu     sync.Mutex
	closed bool
	live   *live
	failed time.Time // when it last could not start
}

// NewProcess makes an engine whose process start starts. The limits are the
// same as in the call of Serve there.
func NewProcess(limits Limits, start func() (Worker, error)) *Process {
	return &Process{limits: limits, start: start}
}

// live is one process.
type live struct {
	Worker
	write   sync.Mutex
	codes   map[string]string // what it knows; under write
	mu      sync.Mutex
	last    uint64
	waiting map[uint64]pending
	gone    bool
	kill    sync.Once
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

func (p *Process) process() *live {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	if p.live != nil && !p.live.ended() {
		return p.live
	}
	if !p.failed.IsZero() && time.Since(p.failed) < again {
		return nil
	}
	w, err := p.start()
	if err != nil {
		p.failed, p.live = time.Now(), nil
		return nil
	}
	p.failed = time.Time{}
	p.live = &live{Worker: w, codes: map[string]string{}, waiting: map[uint64]pending{}}
	go p.live.read(p.limits)
	return p.live
}

func (l *live) ended() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.gone
}

// end kills the process and answers whoever still waits.
func (l *live) end() {
	l.mu.Lock()
	l.gone = true
	for id, w := range l.waiting {
		w.hangs.Stop()
		w.out <- reply{Err: crashed()}
		delete(l.waiting, id)
	}
	l.mu.Unlock()
	l.kill.Do(func() {
		l.In.Close()
		l.Kill()
	})
}

func (l *live) read(limits Limits) {
	defer l.end()
	r := bufio.NewReaderSize(l.Out, 64<<10)
	for {
		var a response
		body, err := readFrame(r, &a, 2*limits.Body)
		if err != nil {
			return
		}
		l.mu.Lock()
		if w, ok := l.waiting[a.ID]; ok {
			w.hangs.Stop()
			w.out <- reply{Head: a.Head, Body: body, Log: a.Log, Err: a.Err}
			delete(l.waiting, a.ID)
		}
		l.mu.Unlock()
	}
}

// send asks the process. If that fails, the process is ended.
func (l *live) send(j job, wait time.Duration, out chan reply) {
	l.mu.Lock()
	if l.gone {
		l.mu.Unlock()
		out <- reply{Err: crashed()}
		return
	}
	l.last++
	id := l.last
	l.waiting[id] = pending{out, time.AfterFunc(wait+grace, l.end)}
	l.mu.Unlock()

	q := request{ID: id, Name: j.Name, Once: j.Once, Function: j.Function, Head: j.Head}
	l.write.Lock()
	defer l.write.Unlock()
	if known, ok := l.codes[j.Name]; !j.Once && ok && known == j.Code {
		q.Known = true
	} else {
		q.Code = j.Code
		if !j.Once {
			l.codes[j.Name] = j.Code
		}
	}
	if writeFrame(l.In, q, j.Body) != nil {
		l.end()
	}
}

func (p *Process) ask(j job) reply {
	l := p.process()
	if l == nil {
		return reply{Err: crashed()}
	}
	out := make(chan reply, 1)
	wait := j.wait(p.limits)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	// Not here, as a process that hangs reads nothing either.
	go l.send(j, wait, out)
	select {
	case r := <-out:
		return r
	case <-timer.C:
		return late()
	}
}

func (p *Process) forget(name string) {
	p.mu.Lock()
	l := p.live
	p.mu.Unlock()
	if l == nil || l.ended() {
		return
	}
	go func() {
		l.write.Lock()
		defer l.write.Unlock()
		if _, ok := l.codes[name]; ok {
			delete(l.codes, name)
			writeFrame(l.In, request{Forget: true, Name: name}, nil)
		}
	}()
}

// Close ends the process.
func (p *Process) Close() {
	p.mu.Lock()
	p.closed = true
	l := p.live
	p.live = nil
	p.mu.Unlock()
	if l != nil {
		l.end()
	}
}
