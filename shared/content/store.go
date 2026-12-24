package content

import (
	"errors"
	"io"
	"os"
	"sync"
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
)

// ErrGone: the store no longer has it.
var ErrGone = errors.New("this is no longer kept")

// Store keeps bodies that are too large for memory in files. They can hold
// passwords: only this user may read them, and Clear deletes them all. What a
// program that crashed left behind is for its next start to delete.
type Store struct {
	// Dir makes a folder for the files and returns it. It is called at the
	// first file, and again if the folder is gone.
	Dir func() (string, error)
	// Free is how many bytes the disk of a folder has left.
	Free func(dir string) (uint64, error)

	mu   sync.Mutex
	dir  string
	open int
	kept map[*Kept]struct{}
	left []string // could not be deleted yet
}

// New is an empty body of which up to most bytes are kept (below 0: all).
func (s *Store) New(most int64) *Kept {
	k := &Kept{s: s, most: most}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kept == nil {
		s.kept = map[*Kept]struct{}{}
	}
	s.kept[k] = struct{}{}
	return k
}

// Clear deletes all bodies, also those that are still coming.
func (s *Store) Clear() {
	s.mu.Lock()
	all := s.kept
	s.kept = nil
	s.mu.Unlock()
	for k := range all {
		k.Remove()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
}

// tidy tries again to delete what could not be. s.mu is held.
func (s *Store) tidy() {
	left := s.left
	s.left = nil
	for _, p := range left {
		s.delete(p)
	}
}

func (s *Store) delete(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.left = append(s.left, path)
	}
}

// room reports whether the disk has some to spare. s.mu is held.
func (s *Store) room() bool {
	free, err := s.Free(s.dir)
	return err == nil && free > freeLeft+freeEvery
}

func (s *Store) file() (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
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
		} else if f, err := os.CreateTemp(s.dir, "body-*"); err == nil { // 0600
			s.open++
			return f, nil
		} else if again {
			return nil, err
		}
		s.dir = "" // the system may have tidied up
	}
}

// Kept is one body in a Store.
type Kept struct {
	s    *Store
	most int64

	mu     sync.Mutex
	memory []byte // all of it, until there is a file
	f      *os.File
	path   string
	size   int64
	next   int64 // size at which the disk is looked at again
	noFile bool  // there can be none
	cut    bool
	gone   bool
}

// Write takes what came next. It never fails: what cannot be kept is cut off,
// and the traffic goes on.
func (k *Kept) Write(b []byte) (int, error) {
	n := len(b)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.gone || k.cut || n == 0 {
		return n, nil
	}
	most := k.most
	if k.noFile && (most < 0 || most > captureLimit) {
		most = captureLimit
	}
	if most >= 0 && k.size+int64(n) > most {
		b, k.cut = b[:max(most-k.size, 0)], true
	}
	if k.path == "" && !k.noFile && len(k.memory)+len(b) > inMemory {
		if f, err := k.s.file(); err != nil {
			k.noFile = true
			if left := captureLimit - k.size; int64(len(b)) > left {
				b, k.cut = b[:left], true
			}
		} else {
			k.f, k.path, k.next = f, f.Name(), freeEvery
			if _, err := f.Write(k.memory); err != nil {
				k.size, k.cut = 0, true
				b = nil
			}
			k.memory = nil
		}
	}
	if k.path == "" {
		k.memory = append(k.memory, b...)
		k.size += int64(len(b))
		return n, nil
	}
	if k.size >= k.next {
		k.next = k.size + freeEvery
		k.s.mu.Lock()
		room := k.s.room()
		k.s.mu.Unlock()
		if !room {
			k.cut = true
			return n, nil
		}
	}
	w, err := k.f.Write(b)
	k.size += int64(w)
	k.cut = k.cut || err != nil
	return n, nil
}

// full: no more is taken.
func (k *Kept) full() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.cut || k.gone
}

// Done is called once no more comes.
func (k *Kept) Done() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.done()
}

func (k *Kept) done() {
	if k.f != nil {
		k.f.Close()
		k.f = nil
		k.s.mu.Lock()
		k.s.open--
		k.s.mu.Unlock()
	}
}

// Size is how much of the body there is, and cut whether it was more.
func (k *Kept) Size() (n int64, cut bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.size, k.cut
}

// Memory is how much memory it takes.
func (k *Kept) Memory() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.memory)
}

// ReadAt reads from it. The file is not left open, so that it can be deleted
// at any time.
func (k *Kept) ReadAt(p []byte, off int64) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.gone:
		return 0, ErrGone
	case off < 0:
		return 0, errors.New("a negative place in the body")
	case off >= k.size:
		return 0, io.EOF
	case k.path == "":
		n := copy(p, k.memory[off:])
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
	f, err := os.Open(k.path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.ReadAt(p, off)
}

// Remove deletes it.
func (k *Kept) Remove() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.gone {
		return
	}
	k.gone = true
	k.done()
	k.memory = nil
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	delete(k.s.kept, k)
	if k.path != "" {
		k.s.delete(k.path)
	}
}
