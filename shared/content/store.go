package content

import (
	"errors"
	"io"
	"os"
	"sync"
	"time"
)

const (
	// inMemory is how much of a body is held before a file takes it.
	inMemory = 4 << 10
	// filesOpen bounds the files written at once: a process may only have
	// so many.
	filesOpen = 64
	// freeLeft is what stays free on the disk, and freeEvery how much is
	// written before that is looked at again.
	freeLeft  = 1 << 30
	freeEvery = 16 << 20
	// waitingMost bounds what waits for the disk, in all. A body that finds
	// no room waits for it, but not more than diskFor in its whole time: then
	// it is cut off.
	waitingMost = 2 << 20
	diskFor     = time.Second
	// writeMost is what is written at once.
	writeMost = 128 << 10
)

// ErrGone: the store no longer has it.
var ErrGone = errors.New("this is no longer kept")

// Store keeps bodies that are too large for memory in files. They can hold
// passwords: only this user may read them, and Clear deletes them all. What a
// program that crashed left behind is for its next start to delete.
//
// One goroutine does all that touches the disk, so that neither the traffic
// nor who holds a lock waits for a slow one.
type Store struct {
	// Dir makes a folder for the files and returns it. It is called at the
	// first file, and again if the folder is gone.
	Dir func() (string, error)
	// Free is how many bytes the disk of a folder has left.
	Free func(dir string) (uint64, error)

	mu      sync.Mutex
	turn    uint64 // how often Clear was called
	kept    map[*Kept]struct{}
	jobs    []job
	waiting int           // bytes in jobs
	moved   chan struct{} // closed when jobs gets shorter; nil: nobody waits
	stuck   bool          // the disk was too slow, and nothing moved since
	running bool          // work
	added   uint64        // jobs so far
	did     uint64        // of them done

	// Only work uses these.
	dir     string
	open    int
	written int64    // since the disk was looked at
	left    []string // could not be deleted yet
}

// job is what work does for a body: write data, or without any end it (then
// is called) or, if it is gone, delete it.
type job struct {
	k    *Kept
	data []byte
	then func(size int64, cut bool)
}

// Turn is what New takes with a body: it is kept only if there was no Clear
// since.
func (s *Store) Turn() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.turn
}

// New is an empty body of which up to most bytes are kept (below 0: all).
func (s *Store) New(most int64, turn uint64) *Kept {
	k := &Kept{s: s, most: most}
	s.mu.Lock()
	defer s.mu.Unlock()
	if turn != s.turn {
		k.gone = true
		return k
	}
	if s.kept == nil {
		s.kept = map[*Kept]struct{}{}
	}
	s.kept[k] = struct{}{}
	return k
}

// Clear drops all bodies, also those that are still coming. Their files are
// deleted at once, but not waited for (Wait).
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.turn++
	for k := range s.kept {
		k.remove()
	}
}

// Wait waits up to most until the disk has all that was asked for by now.
func (s *Store) Wait(most time.Duration) {
	late := time.NewTimer(most)
	defer late.Stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	for all := s.added; s.did < all && s.move(late.C); {
	}
}

// move waits until a job is done; false: late came first. s.mu is held, but
// not meanwhile.
func (s *Store) move(late <-chan time.Time) bool {
	if s.moved == nil {
		s.moved = make(chan struct{})
	}
	moved := s.moved
	s.mu.Unlock()
	defer s.mu.Lock()
	select {
	case <-moved:
		return true
	case <-late:
		return false
	}
}

// add hands work a job. s.mu is held.
func (s *Store) add(j job) {
	if n := len(s.jobs) - 1; j.data != nil && n >= 0 && s.jobs[n].k == j.k && s.jobs[n].data != nil && len(s.jobs[n].data)+len(j.data) <= writeMost {
		s.jobs[n].data = append(s.jobs[n].data, j.data...)
	} else {
		s.jobs = append(s.jobs, j)
		s.added++
	}
	s.waiting += len(j.data)
	if !s.running {
		s.running = true
		go s.work()
	}
}

func (s *Store) work() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.jobs) > 0 {
		j := s.jobs[0]
		s.jobs[0] = job{}
		s.jobs = s.jobs[1:]
		gone := j.k.gone
		s.mu.Unlock()
		switch {
		case gone:
			s.delete(j.k)
		case j.data != nil:
			s.write(j.k, j.data)
		default:
			s.end(j.k)
			size, cut := j.k.Size()
			j.then(size, cut)
		}
		s.mu.Lock()
		s.waiting -= len(j.data)
		s.did++
		s.stuck = false
		s.tell()
	}
	s.running = false
}

func (s *Store) tell() {
	if s.moved != nil {
		close(s.moved)
		s.moved = nil
	}
}

func (s *Store) write(k *Kept, b []byte) {
	if k.f == nil && k.path == "" && !k.noFile {
		f, err := s.file()
		if err != nil {
			k.noFile = true
		} else {
			// Nothing is added to the memory once there are jobs.
			_, err = f.Write(k.memory)
			k.f = f
			s.mu.Lock()
			k.path = f.Name()
			if k.memory = nil; err != nil {
				k.size, k.cut, k.failed = 0, true, true
			}
			s.mu.Unlock()
		}
	}
	if k.noFile {
		s.mu.Lock()
		defer s.mu.Unlock()
		if left := CaptureLimit - len(k.memory); len(b) > left {
			b, k.cut = b[:left], true
		}
		if !k.gone {
			k.memory = append(k.memory, b...)
			k.size += int64(len(b))
		}
		return
	}
	if k.failed {
		return
	}
	w, room := 0, true
	var err error
	if s.written += int64(len(b)); s.written >= freeEvery {
		room = s.room()
	}
	if room {
		w, err = k.f.Write(b)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k.size += int64(w)
	if !room || err != nil {
		k.cut, k.failed = true, true
	}
}

// file makes a file (0600).
func (s *Store) file() (*os.File, error) {
	s.tidy()
	if s.open >= filesOpen {
		return nil, errors.New("too many files")
	}
	for again := false; ; again = true {
		if s.dir == "" {
			dir, err := s.Dir()
			if err != nil {
				return nil, err
			}
			s.dir = dir
		}
		if !s.room() {
			if _, err := os.Stat(s.dir); err == nil || again {
				return nil, errors.New("the disk is nearly full")
			}
		} else if f, err := os.CreateTemp(s.dir, "body-*"); err == nil {
			s.open++
			return f, nil
		} else if again {
			return nil, err
		}
		s.dir = "" // the system may have tidied up
	}
}

// room reports whether the disk has some to spare.
func (s *Store) room() bool {
	free, err := s.Free(s.dir)
	if err != nil || free <= freeLeft+freeEvery {
		return false // and the next one looks again
	}
	s.written = 0
	return true
}

func (s *Store) end(k *Kept) {
	if k.f != nil {
		k.f.Close()
		k.f = nil
		s.open--
	}
}

func (s *Store) delete(k *Kept) {
	s.end(k)
	if k.path != "" {
		s.left = append(s.left, k.path)
		s.mu.Lock()
		k.path = ""
		s.mu.Unlock()
	}
	s.mu.Lock()
	k.memory = nil
	s.mu.Unlock()
	s.tidy()
}

// tidy deletes files, and those again that could not be.
func (s *Store) tidy() {
	left := s.left
	s.left = nil
	for _, p := range left {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.left = append(s.left, p)
		}
	}
}

// Kept is one body in a Store.
type Kept struct {
	s    *Store
	most int64

	// s.mu guards these. path, memory and size are work's once there are
	// jobs, which reads them without it.
	memory []byte // all of it, until there is a file
	path   string
	size   int64 // of what can be read
	came   int64 // the same with what waits for the disk
	queued bool  // work has it, or had
	cut    bool  // no more is taken
	gone   bool
	waited time.Duration // for the disk

	// Only work uses these.
	f      *os.File
	noFile bool // there can be none
	failed bool // nothing more is written
}

// Write takes what came next. It never fails: what cannot be kept is cut off,
// and the traffic goes on.
func (k *Kept) Write(b []byte) (int, error) {
	n := len(b)
	s := k.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if k.gone || k.cut || n == 0 {
		return n, nil
	}
	over := k.most >= 0 && k.came+int64(n) > k.most
	if over {
		b = b[:max(k.most-k.came, 0)]
	}
	if !k.queued && len(k.memory)+len(b) <= inMemory {
		k.memory = append(k.memory, b...)
		k.came += int64(len(b))
		k.size, k.cut = k.came, over
		return n, nil
	}
	if len(b) > 0 && !k.wait() {
		return n, nil
	}
	if len(b) > 0 {
		k.queued = true
		k.came += int64(len(b))
		s.add(job{k: k, data: append([]byte(nil), b...)})
	}
	k.cut = k.cut || over
	return n, nil
}

// wait waits until there is room for a job; false: no more is kept of k.
// s.mu is held, but not meanwhile.
func (k *Kept) wait() bool {
	s := k.s
	if s.waiting < waitingMost {
		return true
	}
	late := time.NewTimer(diskFor - k.waited)
	defer late.Stop()
	defer func(from time.Time) { k.waited += time.Since(from) }(time.Now())
	for s.waiting >= waitingMost && !k.gone && !k.cut {
		if s.stuck || !s.move(late.C) {
			s.stuck, k.cut = true, true
		}
	}
	return !k.gone && !k.cut
}

// full: no more is taken.
func (k *Kept) full() bool {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	return k.cut || k.gone
}

// Done is called once no more comes. then gets what Size does as soon as all
// of it can be read, maybe from another goroutine, and is not called if the
// body is removed before.
func (k *Kept) Done(then func(size int64, cut bool)) {
	s := k.s
	s.mu.Lock()
	if k.gone {
		s.mu.Unlock()
		return
	}
	if k.queued {
		s.add(job{k: k, then: then})
		s.mu.Unlock()
		return
	}
	size, cut := k.size, k.cut
	s.mu.Unlock()
	then(size, cut)
}

// Size is how much of the body can be read, and cut whether it was more.
func (k *Kept) Size() (n int64, cut bool) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	return k.size, k.cut
}

// Gone: it was removed.
func (k *Kept) Gone() bool {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	return k.gone
}

// Memory is how much memory it takes.
func (k *Kept) Memory() int {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	return len(k.memory)
}

// ReadAt reads from it. The file is not left open, so that it can be deleted
// at any time.
func (k *Kept) ReadAt(p []byte, off int64) (int, error) {
	k.s.mu.Lock()
	memory, path, size, gone := k.memory, k.path, k.size, k.gone
	k.s.mu.Unlock()
	switch {
	case gone:
		return 0, ErrGone
	case off < 0:
		return 0, errors.New("a negative place in the body")
	case off >= size:
		return 0, io.EOF
	case path == "":
		n := copy(p, memory[off:])
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, ErrGone
	} else if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.ReadAt(p, off)
}

// Remove drops it. Its file is deleted soon.
func (k *Kept) Remove() {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	k.remove()
}

func (k *Kept) remove() {
	if k.gone {
		return
	}
	k.gone = true
	delete(k.s.kept, k)
	if k.queued {
		k.s.add(job{k: k})
	} else {
		k.memory = nil
	}
}
