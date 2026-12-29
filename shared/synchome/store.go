// Package synchome keeps the document that a person's devices share (package
// policysync) on a computer or router that is always on, their home device. It
// is sealed: the home device has no key and cannot read it, unless it syncs
// itself as any other device does. What is in it, and what becomes of two
// changes, is up to the devices.
package synchome

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// MaxData is the largest document, sealed. In iCloud it is 1 MB.
	MaxData = 4 << 20
	// earlier copies: so many are kept, and one is no more than so much newer
	// than the one before. Many changes in a row leave the older ones there.
	mostCopies = 5
	copyEvery  = time.Hour
)

var (
	// ErrChanged: another device was faster. Read again, then merge.
	ErrChanged = errors.New("another device changed it meanwhile")
	// ErrNotSealed: the devices only leave locked documents here.
	ErrNotSealed = errors.New("this is not a locked document")
	ErrTooLarge  = errors.New("the document is too large")
	// ErrNoCopy: there is no such copy (any more).
	ErrNoCopy = errors.New("there is no such copy")
	// ErrLinked: another device joins these devices with iCloud.
	ErrLinked = errors.New("another device is the link to iCloud")
)

// Info is about one version of the document.
type Info struct {
	// Tag is another one each time that it is written.
	Tag string    `json:"tag"`
	At  time.Time `json:"at"`
	// By is what the device is called that wrote it.
	By   string `json:"by,omitempty"`
	Size int    `json:"size"`
}

// Device is one that syncs.
type Device struct{ Name, Pin string }

// Version is the document with what is known about it.
type Version struct {
	Info
	Doc json.RawMessage `json:"doc,omitempty"`
}

// file is a version as it lies on the disk.
type file struct {
	Info
	Doc json.RawMessage `json:"doc"`
}

// Store keeps the document in a folder of its own.
type Store struct {
	dir string
	now func() time.Time

	mu      sync.Mutex
	read    bool // the folder was looked at
	current Info // no Tag: there is none
	link    string
	changed chan struct{} // closed at the next change
}

// Open is the store in the folder dir, which is made when something is written.
func Open(dir string) *Store {
	return &Store{dir: dir, now: time.Now, changed: make(chan struct{})}
}

func (s *Store) path() string     { return filepath.Join(s.dir, "current.json") }
func (s *Store) linkPath() string { return filepath.Join(s.dir, "link") }

const (
	copyPrefix = "copy-"
	tempFiles  = ".sync-*.tmp"
)

// load reads what is there, once. s.mu is held. A file that cannot be read is
// an error and not an empty place: that would tell the devices that it was
// emptied.
func (s *Store) load() error {
	if s.read {
		return nil
	}
	f, err := readFile(s.path())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	link, err := os.ReadFile(s.linkPath())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// What a power cut left.
	if left, err := filepath.Glob(filepath.Join(s.dir, tempFiles)); err == nil {
		for _, f := range left {
			os.Remove(f)
		}
	}
	s.current, s.link, s.read = f.Info, strings.TrimSpace(string(link)), true
	return nil
}

func readFile(path string) (file, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return file{}, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return file{}, fmt.Errorf("%s: %w", path, err)
	}
	if f.Tag == "" || !isSealed(f.Doc) {
		return file{}, fmt.Errorf("%s: %w", path, ErrNotSealed)
	}
	f.Size = len(f.Doc)
	return f, nil
}

// Get is the newest version; without a Tag there is none.
func (s *Store) Get() (Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return Version{}, err
	}
	if s.current.Tag == "" {
		return Version{}, nil
	}
	f, err := readFile(s.path())
	if err != nil {
		return Version{}, err
	}
	return Version(f), nil
}

// Info is about the newest version.
func (s *Store) Info() (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.load()
	return s.current, err
}

// Wait returns once the newest version is another one than tag, or ctx ends.
func (s *Store) Wait(ctx context.Context, tag string) (Info, error) {
	for {
		s.mu.Lock()
		err, now, changed := s.load(), s.current, s.changed
		s.mu.Unlock()
		if err != nil || now.Tag != tag {
			return now, err
		}
		select {
		case <-ctx.Done():
			return now, nil
		case <-changed:
		}
	}
}

// Put writes doc in the place of the version over ("": there is none).
// ErrChanged: the newest is another one. asLink: it comes from the link to
// iCloud, which by may not be any more.
func (s *Store) Put(over string, doc json.RawMessage, by Device, asLink bool) (Info, error) {
	switch {
	case len(doc) > MaxData:
		return Info{}, ErrTooLarge
	case !isSealed(doc):
		return Info{}, ErrNotSealed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return Info{}, err
	}
	if asLink && (by.Pin == "" || s.link != by.Pin) {
		return s.current, ErrLinked
	}
	if s.current.Tag != over {
		return s.current, ErrChanged
	}
	return s.write(doc, by.Name)
}

// write makes doc the newest version. s.mu is held.
func (s *Store) write(doc json.RawMessage, by string) (Info, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return Info{}, err
	}
	if err := s.keepCopy(); err != nil {
		return Info{}, err
	}
	tag := make([]byte, 16)
	rand.Read(tag)
	info := Info{Tag: hex.EncodeToString(tag), At: s.now().UTC().Truncate(time.Second), By: by, Size: len(doc)}
	b, err := json.Marshal(file{info, doc})
	if err != nil {
		return Info{}, err
	}
	if err := writeFile(s.path(), b); err != nil {
		// The new one may lie there: look again.
		s.read = false
		return Info{}, err
	}
	s.current = info
	close(s.changed)
	s.changed = make(chan struct{})
	return info, nil
}

// keepCopy makes the newest version an earlier copy, if it is time for one.
func (s *Store) keepCopy() error {
	if s.current.Tag == "" {
		return nil
	}
	all, err := s.copies()
	if err != nil {
		return err
	}
	// A clock that went back does not end the copies.
	if len(all) > 0 {
		if since := s.current.At.Sub(all[0].At); since >= 0 && since < copyEvery {
			return nil
		}
	}
	b, err := os.ReadFile(s.path())
	if err != nil {
		return err
	}
	if err := writeFile(s.copyPath(s.current.Tag), b); err != nil {
		return err
	}
	for _, old := range all[min(len(all), mostCopies-1):] {
		if err := os.Remove(s.copyPath(old.Tag)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) copyPath(tag string) string {
	return filepath.Join(s.dir, copyPrefix+tag+".json")
}

// Copies are the earlier versions that are still there, the newest first.
func (s *Store) Copies() ([]Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.copies()
}

func (s *Store) copies() ([]Info, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Info
	for _, e := range entries {
		tag, ok := strings.CutPrefix(e.Name(), copyPrefix)
		if tag, ok = strings.CutSuffix(tag, ".json"); !ok || !strings.HasPrefix(e.Name(), copyPrefix) {
			continue
		}
		// One that cannot be read is none, and goes when the others do not
		// need it any more.
		f, err := readFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			f = file{}
		}
		f.Tag = tag
		out = append(out, f.Info)
	}
	slices.SortStableFunc(out, func(a, b Info) int { return b.At.Compare(a.At) })
	return out, nil
}

// Restore makes an earlier copy the newest version. The devices see an old
// copy (policysync.Doc.Count) and put in what they have: nothing is deleted.
func (s *Store) Restore(tag, by string) (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return Info{}, err
	}
	all, err := s.copies()
	if err != nil {
		return Info{}, err
	}
	// By the list: tag comes from outside.
	if !slices.ContainsFunc(all, func(i Info) bool { return i.Tag == tag }) {
		return Info{}, ErrNoCopy
	}
	f, err := readFile(s.copyPath(tag))
	if err != nil {
		return Info{}, err
	}
	return s.write(f.Doc, by)
}

// Link is the pin of the device that joins these devices with iCloud, "" if
// there is none.
func (s *Store) Link() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.load()
	return s.link, err
}

// SetLink makes pin the only link, in the place of was ("": there is none).
// ErrLinked: another one is. An empty pin ends it.
func (s *Store) SetLink(pin, was string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	if s.link != was {
		return ErrLinked
	}
	if pin == was {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	if err := writeFile(s.linkPath(), []byte(pin+"\n")); err != nil {
		return err
	}
	s.link = pin
	return nil
}

// isSealed: doc is a document as the devices leave it outside, with nothing in
// it that can be read: {"format":9,"sealed":{"key":"..","data":".."}}.
func isSealed(doc json.RawMessage) bool {
	var d struct {
		Format int
		Sealed *struct {
			Key  string
			Data []byte
		}
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	return dec.Decode(&d) == nil && !dec.More() && d.Format > 0 && d.Sealed != nil && d.Sealed.Key != "" && len(d.Sealed.Data) > 0
}

// writeFile replaces the file at path, readable by its owner only. After a
// power cut it is the old one or the new one.
func writeFile(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), tempFiles)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(0o600)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The new name too, where a folder can be synced (not on Windows).
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
