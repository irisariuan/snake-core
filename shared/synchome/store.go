// Package synchome keeps the document that a person's devices share (package
// policysync) on a computer or router that is always on, their home device. It
// is sealed: the home device has no key and cannot read it, unless it syncs
// itself as any other device does. What is in it, and what becomes of two
// changes, is up to the devices.
package synchome

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	// So many earlier versions are kept as copies. One is made when the
	// version that is replaced is at least so much newer than the last copy:
	// many changes in a row leave the older copies there.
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
	// ErrDamaged: what is kept here is gone or cannot be read. Restore can
	// still put back a copy, if there is one; else Clear begins anew.
	ErrDamaged = errors.New("what is kept here is damaged")
	errOthers  = errors.New("the files of what is synced were replaced, so the newest version was not saved")
)

// Info is about one version of the document.
type Info struct {
	// Tag is another one each time that it is written.
	Tag string `json:"tag"`
	// Line is another one when the versions do not follow from those before:
	// an earlier copy was put back, or the first one was written. A device
	// saves it with what it remembers of the last round (policysync.State).
	// Where another line is, it was never here: it must begin with an empty
	// State, or it deletes what the copy did not have. The document's own ID
	// and Count do not show this once another device wrote after the copy.
	Line string    `json:"line,omitempty"`
	At   time.Time `json:"at"`
	// By is what the device is called that wrote it.
	By   string `json:"by,omitempty"`
	Size int    `json:"size"`
}

// Device is one that syncs.
type Device struct{ Name, Pin string }

// Version is the document with what is known about it.
type Version struct {
	Info
	Doc json.RawMessage
}

// The folder has the documents, each in a file named after its tag
// (docPath), and index.json, which says what they are. A document is written
// before the index names it, and removed after the index does not any more.
type index struct {
	// Format is indexFormat. Without it the file is damaged, not empty.
	Format int `json:"format"`
	// Current is the newest version, Copies are the earlier ones, the newest
	// first.
	Current *entry  `json:"current,omitempty"`
	Copies  []entry `json:"copies,omitempty"`
	// Link is the pin of the link to iCloud that joined last, or was named since.
	Link string `json:"link,omitempty"`
	// More: the devices left newer versions, which were not saved yet
	// (Store.hold).
	More bool `json:"more,omitempty"`
}

type entry struct {
	Info
	// Sum is the document's SHA-256 ("": not known).
	Sum string `json:"sum"`
}

const (
	indexName   = "index.json"
	indexFormat = 1

	docPrefix = "doc-"
	docSuffix = ".json"
	tmpPrefix = ".sync-"
)

// Store keeps the document in a folder of its own.
type Store struct {
	dir string
	now func() time.Time

	// mu is held while files are used. Nothing that they say is kept in memory,
	// but for held: the folder may be on a drive that is gone, or another one.
	mu      sync.Mutex
	changed chan struct{} // closed at the next change
	fine    seen          // the last file that Check found in order

	// For a router, whose memory wears with each write. most is the largest
	// document. every is how far apart the versions of the devices are saved at
	// least: those in between are only in held, and the last one is saved by
	// timer. saved is when that was done last.
	most  int
	every time.Duration
	logf  func(string, ...any)
	saved time.Time
	held  *held
	timer *time.Timer
}

// held is the newest version while it is not saved, with the index that names it.
type held struct {
	x   index
	doc json.RawMessage
	// on is the tag of the last version that was saved, trouble why this one
	// could not be.
	on      string
	trouble error
}

// Open is the store in the folder dir, which Create has made.
func Open(dir string) *Store {
	return &Store{dir: dir, now: time.Now, changed: make(chan struct{}), most: MaxData, logf: func(string, ...any) {}}
}

func (s *Store) docPath(tag string) string { return filepath.Join(s.dir, docPrefix+tag+docSuffix) }

// Create makes the folder with nothing in it, if there is none. It is for when
// the person switches this on: later a folder that is not there is one that got
// lost, or on a drive that is not connected.
func (s *Store) Create() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.index()
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if docs, err := s.docs(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	} else if len(docs) > 0 {
		return fmt.Errorf("%w: there is no %s", ErrDamaged, indexName)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	return s.writeIndex(&index{})
}

// Clear removes the document and its copies, also damaged ones, and begins
// anew. The devices keep what they have; the next one leaves it here. Nobody is
// the link to iCloud any more.
func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	x := &index{}
	if err := s.writeIndex(x); err != nil {
		return err
	}
	s.drop()
	s.clean(x)
	s.tell()
	return nil
}

// docs are the tags of the documents in the folder.
func (s *Store) docs() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if tag, ok := strings.CutPrefix(e.Name(), docPrefix); ok {
			if tag, ok = strings.CutSuffix(tag, docSuffix); ok {
				out = append(out, tag)
			}
		}
	}
	return out, nil
}

// index is what is there now. s.mu is held. ErrDamaged: it cannot be read or is
// gone. That is no empty place: the devices would take it for one that was
// emptied.
func (s *Store) index() (*index, error) {
	if s.held != nil {
		x := s.held.x
		x.Copies = slices.Clone(x.Copies)
		return &x, nil
	}
	x, err := s.readIndex()
	if err != nil || !x.More {
		return x, err
	}
	// Snake or the power went off before the newer versions were saved. The
	// devices that saw them must not take what is missing now for deleted.
	x.More = false
	if x.Current != nil {
		x.Current.Line = random()
	}
	return x, s.writeIndex(x)
}

func (s *Store) readIndex() (*index, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, indexName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", ErrDamaged, err)
	}
	if err != nil {
		return nil, err
	}
	x := &index{}
	if err := json.Unmarshal(b, x); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrDamaged, indexName, err)
	}
	switch {
	case x.Format <= 0:
		return nil, fmt.Errorf("%w: %s says nothing", ErrDamaged, indexName)
	case x.Format > indexFormat:
		return nil, fmt.Errorf("%s was written by a newer version of Snake", indexName)
	}
	return x, nil
}

// readDoc reads the document of e.
func (s *Store) readDoc(e entry) (json.RawMessage, error) {
	if s.isHeld(e.Tag) {
		return s.held.doc, nil
	}
	b, err := os.ReadFile(s.docPath(e.Tag))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %v", ErrDamaged, err)
	}
	if err != nil {
		return nil, err
	}
	if e.Sum != "" && e.Sum != sum(b) {
		return nil, fmt.Errorf("%w: document %s", ErrDamaged, e.Tag)
	}
	return b, nil
}

func (s *Store) isHeld(tag string) bool { return s.held != nil && s.held.x.Current.Tag == tag }

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Get is the newest version; without a Tag there is none.
func (s *Store) Get() (Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.index()
	if err != nil || x.Current == nil {
		return Version{}, err
	}
	doc, err := s.readDoc(*x.Current)
	if err != nil {
		return Version{}, err
	}
	return Version{x.Current.Info, doc}, nil
}

// made says whether the folder is there.
func (s *Store) made() bool {
	_, err := os.Stat(s.dir)
	return err == nil
}

// Check is Info, with an error also if the document itself is damaged. It reads
// the document only when its file is another one than the last time.
func (s *Store) Check() (Info, error) {
	s.mu.Lock()
	info, err := s.info()
	unsaved := s.isHeld(info.Tag)
	if unsaved {
		err = s.held.trouble
	}
	s.mu.Unlock()
	if err != nil || info.Tag == "" || unsaved {
		return info, err
	}
	st, err := os.Stat(s.docPath(info.Tag))
	if err == nil {
		now := seen{info.Tag, st.ModTime(), st.Size()}
		s.mu.Lock()
		same := s.fine == now
		s.mu.Unlock()
		if same {
			return info, nil
		}
		v, err := s.Get()
		if err == nil && v.Tag == info.Tag {
			s.mu.Lock()
			s.fine = now
			s.mu.Unlock()
		}
		return cmp.Or(v.Info, info), err
	}
	if errors.Is(err, fs.ErrNotExist) {
		err = fmt.Errorf("%w: %v", ErrDamaged, err)
	}
	return info, err
}

// seen is a document's file as it was.
type seen struct {
	tag  string
	at   time.Time
	size int64
}

// Info is about the newest version.
func (s *Store) Info() (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info()
}

func (s *Store) info() (Info, error) {
	x, err := s.index()
	if err != nil || x.Current == nil {
		return Info{}, err
	}
	return x.Current.Info, nil
}

// Wait returns once the newest version is another one than tag, or ctx ends.
func (s *Store) Wait(ctx context.Context, tag string) (Info, error) {
	for {
		s.mu.Lock()
		now, err := s.info()
		changed := s.changed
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

// As says for whom a device writes.
type As string

const (
	AsDevice As = "" // for itself
	// AsLink: it joined with iCloud, as any device may that can tell from the
	// histories what the others did (homesync/link.go). From now on it is the one
	// that Store.Link names.
	AsLink As = "link"
	// AsOnlyLink: the same, but only while it is named: only the one that joined
	// last knows enough. Else ErrLinked.
	AsOnlyLink As = "only"
)

// Put writes doc in the place of the version over ("": there is none).
// ErrChanged: the newest is another one.
func (s *Store) Put(over string, doc json.RawMessage, by Device, as As) (Info, error) {
	if len(doc) > s.most {
		return Info{}, ErrTooLarge
	}
	doc, err := sealed(doc)
	if err != nil {
		return Info{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.index()
	if err != nil {
		return Info{}, err
	}
	var now Info
	if x.Current != nil {
		now = x.Current.Info
	}
	if as == AsOnlyLink && (by.Pin == "" || x.Link != by.Pin) {
		return now, ErrLinked
	}
	if now.Tag != over {
		return now, ErrChanged
	}
	if s.copyDue(x) {
		if err := s.save(); err != nil { // the copy is a file
			return Info{}, err
		}
		s.keep(x, "")
	}
	if as == AsLink && by.Pin != "" {
		x.Link = by.Pin
	}
	e := newEntry(doc, cmp.Or(now.Line, random()), by.Name, s.now())
	if since := s.now().Sub(s.saved); !s.saved.IsZero() && since >= 0 && since < s.every {
		return e.Info, s.hold(x, e, doc, s.every-since)
	}
	if err := s.ours(); err != nil {
		return Info{}, err
	}
	return e.Info, s.write(x, e, doc)
}

// hold makes doc the newest version of x in memory only, and has it saved after
// that time. s.mu is held.
func (s *Store) hold(x *index, e entry, doc json.RawMessage, after time.Duration) error {
	h := &held{doc: doc}
	if s.held != nil {
		h.on, h.trouble = s.held.on, s.held.trouble
	} else {
		last, err := s.readIndex()
		if err != nil {
			return err
		}
		last.More = true
		if err := s.writeIndex(last); err != nil {
			return err
		}
		if last.Current != nil {
			h.on = last.Current.Tag
		}
	}
	x.Current = &e
	h.x = *x
	s.held = h
	if s.timer == nil {
		s.timer = time.AfterFunc(after, s.saveLater)
	}
	s.tell()
	return nil
}

func (s *Store) saveLater() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.timer = nil
	if err := s.save(); err != nil {
		s.logf("sync: %v", err)
	}
	if s.held != nil && s.every > 0 {
		s.timer = time.AfterFunc(s.every, s.saveLater)
	}
}

// save saves the version that is only in memory, if there is one. s.mu is held.
func (s *Store) save() error {
	if s.held == nil {
		return nil
	}
	err := s.ours()
	if err == nil {
		x := s.held.x
		err = s.store(&x, s.held.doc)
	}
	if err != nil && s.held != nil {
		s.held.trouble = err
	}
	return err
}

// ours says why the version in memory does not belong to the files that are
// there. If they are others, on another drive for example, they count and it is
// forgotten. s.mu is held.
func (s *Store) ours() error {
	if s.held == nil {
		return nil
	}
	last, err := s.readIndex()
	if errors.Is(err, ErrDamaged) {
		// Only the index: saving mends it.
		if _, serr := os.Stat(s.docPath(s.held.on)); serr == nil {
			return nil
		}
	}
	if err != nil || last.More && (last.Current == nil || last.Current.Tag == s.held.on) {
		return err
	}
	s.drop()
	s.tell()
	return errOthers
}

// Close saves what is only in memory. What comes later is saved at once.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.every = 0
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	return s.save()
}

// drop forgets the version in memory. s.mu is held.
func (s *Store) drop() {
	s.held = nil
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}

// copyDue: the newest version becomes a copy when it is replaced. A last copy
// from the future (the clock was wrong) counts as an old one.
func (s *Store) copyDue(x *index) bool {
	if x.Current == nil {
		return false
	}
	if len(x.Copies) == 0 {
		return true
	}
	since := x.Current.At.Sub(x.Copies[0].At)
	return since < 0 || since >= copyEvery
}

// keep makes the newest version a copy, if it can be read. When there are too
// many the oldest goes, but not the one with the tag spare.
func (s *Store) keep(x *index, spare string) {
	if x.Current == nil {
		return
	}
	if _, err := s.readDoc(*x.Current); err != nil {
		return
	}
	x.Copies = slices.Insert(x.Copies, 0, *x.Current)
	x.trim(spare)
}

func (x *index) trim(spare string) {
	for i := len(x.Copies) - 1; len(x.Copies) > mostCopies; i-- {
		if x.Copies[i].Tag != spare {
			x.Copies = slices.Delete(x.Copies, i, i+1)
		}
	}
}

func newEntry(doc json.RawMessage, line, by string, at time.Time) entry {
	return entry{Info{Tag: random(), Line: line, At: at.UTC().Truncate(time.Second), By: by, Size: len(doc)}, sum(doc)}
}

// write makes doc the newest version of x and saves both. s.mu is held.
func (s *Store) write(x *index, e entry, doc json.RawMessage) error {
	x.Current = &e
	if err := s.store(x, doc); err != nil {
		return err
	}
	s.tell()
	return nil
}

// store saves x and its newest version. s.mu is held.
func (s *Store) store(x *index, doc json.RawMessage) error {
	if err := WriteFile(s.docPath(x.Current.Tag), doc); err != nil {
		return err
	}
	x.More = false
	if err := s.writeIndex(x); err != nil {
		return err
	}
	s.drop()
	s.saved = s.now()
	s.clean(x)
	return nil
}

// tell wakes who waits for a change. s.mu is held.
func (s *Store) tell() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *Store) writeIndex(x *index) error {
	x.Format = indexFormat
	b, err := json.MarshalIndent(x, "", "  ")
	if err != nil {
		return err
	}
	return WriteFile(filepath.Join(s.dir, indexName), append(b, '\n'))
}

// clean removes the files that x does not name and what a power cut left. One
// that cannot be removed now goes the next time.
func (s *Store) clean(x *index) {
	entries, _ := os.ReadDir(s.dir)
	for _, e := range entries {
		tag, doc := strings.CutPrefix(e.Name(), docPrefix)
		tag = strings.TrimSuffix(tag, docSuffix)
		used := x.Current != nil && x.Current.Tag == tag ||
			slices.ContainsFunc(x.Copies, func(c entry) bool { return c.Tag == tag })
		if doc && !used || strings.HasPrefix(e.Name(), tmpPrefix) {
			_ = os.Remove(filepath.Join(s.dir, e.Name()))
		}
	}
}

// Copies are the earlier versions that are still there, the newest first.
// Where the index is damaged they are all the documents that are there.
func (s *Store) Copies() ([]Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.orFound()
	if err != nil {
		return nil, err
	}
	out := make([]Info, len(x.Copies))
	for i, c := range x.Copies {
		out[i] = c.Info
	}
	return out, nil
}

// orFound is the index, or one of what is in the folder if it is damaged.
func (s *Store) orFound() (*index, error) {
	x, err := s.index()
	if !errors.Is(err, ErrDamaged) {
		return x, err
	}
	tags, derr := s.docs()
	if errors.Is(derr, fs.ErrNotExist) {
		return nil, err // the folder is gone, not only the index
	}
	if derr != nil {
		return nil, derr
	}
	x = &index{}
	for _, tag := range tags {
		if st, err := os.Stat(s.docPath(tag)); err == nil {
			x.Copies = append(x.Copies, entry{Info: Info{Tag: tag, At: st.ModTime().UTC().Truncate(time.Second), Size: int(st.Size())}})
		}
	}
	slices.SortFunc(x.Copies, func(a, b entry) int { return b.At.Compare(a.At) })
	return x, nil
}

// Restore makes an earlier copy the newest version, on a line of its own
// (Info.Line). The version that it replaces is kept as a copy. After damage to
// the index nobody is the link to iCloud any more.
func (s *Store) Restore(tag, by string) (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.save(); err != nil {
		return Info{}, err
	}
	x, err := s.orFound()
	if err != nil {
		return Info{}, err
	}
	// By the list: tag comes from outside.
	i := slices.IndexFunc(x.Copies, func(c entry) bool { return c.Tag == tag })
	if i < 0 {
		return Info{}, ErrNoCopy
	}
	doc, err := s.readDoc(x.Copies[i])
	if err != nil {
		return Info{}, err
	}
	if doc, err = sealed(doc); err != nil {
		return Info{}, fmt.Errorf("%w: document %s", ErrDamaged, tag)
	}
	// One that was itself put back is among the copies already.
	if x.Current != nil && !slices.ContainsFunc(x.Copies, func(c entry) bool { return c.Sum == x.Current.Sum }) {
		s.keep(x, tag)
	}
	x.trim(tag) // all that were found, after damage
	e := newEntry(doc, random(), by, s.now())
	return e.Info, s.write(x, e, doc)
}

// Link is the pin of the device that joins these devices with iCloud, "" if
// there is none.
func (s *Store) Link() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.index()
	if err != nil {
		return "", err
	}
	return x.Link, nil
}

// SetLink names pin as the link, in the place of was ("": there is none).
// ErrLinked: another one is. An empty pin ends it.
func (s *Store) SetLink(pin, was string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.index()
	if err != nil {
		return err
	}
	if x.Link != was {
		return ErrLinked
	}
	if pin == was {
		return nil
	}
	if err := s.save(); err != nil {
		return err
	}
	x.Link = pin
	return s.writeIndex(x)
}

func random() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// envelope is a document as the devices leave it outside.
type envelope struct {
	Format int      `json:"format"`
	Sealed contents `json:"sealed"`
}

type contents struct {
	// Key is the id of the key that opens it, Data the encrypted document
	// (base64).
	Key  string `json:"key"`
	Data string `json:"data"`
}

// sealed is doc written anew, with nothing but what an envelope has.
// ErrNotSealed: it has something else. That Data is encrypted is up to the
// devices: nobody here can tell.
func sealed(doc json.RawMessage) (json.RawMessage, error) {
	if len(doc) > MaxData {
		return nil, ErrTooLarge
	}
	var e envelope
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, ErrNotSealed
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrNotSealed
	}
	if e.Format <= 0 || !goodKey(e.Sealed.Key) || e.Sealed.Data == "" || strings.ContainsAny(e.Sealed.Data, "\r\n") {
		return nil, ErrNotSealed
	}
	if _, err := base64.StdEncoding.DecodeString(e.Sealed.Data); err != nil {
		return nil, ErrNotSealed
	}
	return json.Marshal(e)
}

// goodKey: an id as the devices make them.
func goodKey(id string) bool {
	return id != "" && len(id) <= 64 && strings.IndexFunc(id, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-')
	}) < 0
}

// WriteFile replaces the file at path, readable by its owner only (on Windows:
// by whom the folder allows). After a power cut it is the old one or the new
// one.
func WriteFile(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), tmpPrefix+"*.tmp")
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
