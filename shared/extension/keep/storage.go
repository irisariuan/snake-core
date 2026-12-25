package keep

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/match"
)

// StorageFile, next to the settings, has the storages of extensions.
const StorageFile = "extensions-storage"

// Cloud: storages that ask for it are in the person's iCloud here, once the app
// carries them there (Keeper.Meet).
var Cloud = runtime.GOOS == "darwin" || runtime.GOOS == "ios"

// What an app is shown of a storage.
const (
	shownValues = 200
	shownLength = 300
)

// StorageView is a storage for the app.
type StorageView struct {
	Area   string `json:"area"`
	Name   string `json:"name,omitempty"` // of a shared one
	ICloud bool   `json:"icloud,omitempty"`
	Size   int    `json:"size"` // in bytes
	Count  int    `json:"count"`
	// Values are the first ones, long ones cut.
	Values []ValueView `json:"values"`
	// Holds are what may be in it of what extensions were told.
	Holds []string `json:"holds,omitempty"`
}

// ValueView is one value.
type ValueView struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Cut   bool   `json:"cut,omitempty"`
}

// stored reads the storages, once, and has changes saved from then on.
func (x *Keeper) stored() {
	x.loaded.Do(func() {
		x.wmu.Lock()
		defer x.wmu.Unlock()
		x.loadStorage()
	})
}

// again reads them again if someone else changed the file since.
func (x *Keeper) again() {
	x.wmu.Lock()
	defer x.wmu.Unlock()
	x.smu.Lock()
	same := x.unread || sameFile(x.was, x.look())
	x.smu.Unlock()
	if !same {
		x.loadStorage()
	}
}

func (x *Keeper) look() os.FileInfo {
	st, _ := os.Stat(x.storage)
	return st
}

// seen notes the file as it is now. x.smu is held.
func (x *Keeper) seen() {
	if x.was = x.look(); x.was != nil {
		x.size = x.was.Size()
	}
}

func sameFile(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

// loadStorage reads them. x.wmu is held.
func (x *Keeper) loadStorage() {
	x.smu.Lock()
	x.seen()
	was := x.unread
	x.smu.Unlock()
	k, err := readStorage(x.storage)
	unread := false
	switch {
	case err == nil || errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, errStorage):
		x.logf("extensions: what they stored cannot be read, so they start without it: %v", err)
		// Kept aside, as the next change writes a new one.
		os.Rename(x.storage, x.storage+".bad")
	default:
		// It may be read another time: until then nothing is written over it.
		unread = true
		if !was {
			x.logf("extensions: what they stored cannot be read now: %v", err)
		}
	}
	x.smu.Lock()
	x.unread = unread
	if unread {
		x.wait(x.retry)
	}
	x.smu.Unlock()
	if unread && was {
		return
	}
	x.Host.Load(k, func() {
		x.smu.Lock()
		defer x.smu.Unlock()
		x.dirty = true
		// Less often when there is much to write.
		x.wait(min(x.delay*time.Duration(1+x.size>>19), 10*time.Minute))
	})
}

// wait has them written later, if that is not to happen yet. x.smu is held.
func (x *Keeper) wait(d time.Duration) {
	if x.later == nil && !x.over {
		x.later = time.AfterFunc(d, x.saveLater)
	}
}

// saveLater is saveStorage when its time has come. One for a single call
// leaves it to Close.
func (x *Keeper) saveLater() {
	if x.File == nil {
		x.saveStorage()
	}
}

// saveStorage writes them if they changed. Several changes are written
// together.
func (x *Keeper) saveStorage() {
	x.wmu.Lock()
	defer x.wmu.Unlock()
	x.smu.Lock()
	if x.done {
		x.smu.Unlock()
		return
	}
	dirty, unread := x.dirty, x.unread
	x.dirty = false
	if x.later != nil {
		x.later.Stop()
		x.later = nil
	}
	x.smu.Unlock()
	if unread {
		x.loadStorage() // what was stored counts, not what came since
		return
	}
	if !dirty {
		return
	}
	err := writeStorage(x.storage, x.Host.Keep())
	x.smu.Lock()
	defer x.smu.Unlock()
	if err != nil {
		x.logf("extensions: could not save what they stored: %v", err)
		x.dirty = true
		x.wait(x.retry)
		return
	}
	x.seen()
}

// The file has a line of JSON, then all values one behind the other, each with
// its length: as JSON a value could take six times the room, twice in memory.

const storageMark = "snake extensions storage 1\n"

var errUnread = errors.New("what extensions stored cannot be read now: try it again later")

// errStorage: the file is there but wrong.
var errStorage = errors.New("the file is damaged")

type storageHead struct {
	Stores  []storageArea        `json:"stores"`
	Fetched map[string]time.Time `json:"fetched,omitempty"`
	Newest  int64                `json:"newest,omitempty"`
}

type storageArea struct {
	Area  string           `json:"area"`
	Marks []extension.Mark `json:"marks,omitempty"`
	Count int              `json:"count"`
	Past  *extension.Past  `json:"past,omitempty"`
}

// writeStorage puts a new file in place of path, for this user only.
func writeStorage(path string, k extension.Kept) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".extensions-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	w := bufio.NewWriter(tmp) // keeps the first error
	w.WriteString(storageMark)
	head := storageHead{Fetched: k.Fetched, Newest: k.Newest}
	for _, s := range k.Stores {
		head.Stores = append(head.Stores, storageArea{s.Area, s.Marks, len(s.Values), s.Past})
	}
	err = json.NewEncoder(w).Encode(head)
	text := func(s string) {
		w.Write(binary.AppendUvarint(nil, uint64(len(s))))
		w.WriteString(s)
	}
	for _, s := range k.Stores {
		for name, value := range s.Values {
			text(name)
			text(value)
		}
	}
	w.WriteString(storageMark) // the end is there too
	if ferr := w.Flush(); err == nil {
		err = ferr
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
	return os.Rename(tmp.Name(), path)
}

func readStorage(path string) (k extension.Kept, err error) {
	file, err := os.Open(path)
	if err != nil {
		return k, err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return k, err
	}
	r := bufio.NewReader(file)
	bad := func(err error) error {
		if _, disk := errors.AsType[*fs.PathError](err); disk {
			return err // it may be read another time
		}
		return fmt.Errorf("%w: %v", errStorage, err)
	}
	mark := func() error {
		b := make([]byte, len(storageMark))
		if _, err := io.ReadFull(r, b); err != nil {
			return err
		}
		if string(b) != storageMark {
			return errors.New("it is no such file")
		}
		return nil
	}
	if err := mark(); err != nil {
		return k, bad(err)
	}
	line, err := r.ReadBytes('\n')
	if err != nil {
		return k, bad(err)
	}
	var head storageHead
	if err := json.Unmarshal(line, &head); err != nil {
		return k, bad(err)
	}
	text := func() (string, error) {
		n, err := binary.ReadUvarint(r)
		if err != nil {
			return "", err
		}
		if n > uint64(st.Size()) {
			return "", io.ErrUnexpectedEOF
		}
		b := make([]byte, n)
		_, err = io.ReadFull(r, b)
		return string(b), err
	}
	out := extension.Kept{Fetched: head.Fetched, Newest: head.Newest}
	for _, a := range head.Stores {
		s := extension.Saved{Area: a.Area, Marks: a.Marks, Past: a.Past, Values: map[string]string{}}
		for range a.Count {
			name, err := text()
			if err != nil {
				return k, bad(err)
			}
			if s.Values[name], err = text(); err != nil {
				return k, bad(err)
			}
		}
		out.Stores = append(out.Stores, s)
	}
	if err := mark(); err != nil {
		return k, bad(err)
	}
	return out, nil
}

// Storage are the storages that an extension asks for, with what is in them.
func (x *Keeper) Storage(name string) ([]StorageView, error) {
	x.mu.Lock()
	e, ok := x.find(name)
	x.mu.Unlock()
	if !ok {
		return nil, errNoExtension
	}
	x.stored()
	out := []StorageView{}
	wishes, _ := extension.Wishes(e.Code)
	for _, w := range wishes {
		area := w.Area(e.Name)
		if area == "" {
			continue
		}
		s := x.Host.Storage(area)
		v := StorageView{Area: area, Name: w.Name, ICloud: w.ICloud && Cloud, Count: len(s.Values), Values: []ValueView{}}
		names := []string{}
		for n, value := range s.Values {
			names = append(names, n)
			v.Size += len(n) + len(value)
		}
		slices.Sort(names)
		for _, n := range names[:min(len(names), shownValues)] {
			one := ValueView{Name: n, Value: s.Values[n]}
			if len(one.Value) > shownLength {
				cut := shownLength
				for !utf8.RuneStart(one.Value[cut]) {
					cut--
				}
				one.Value, one.Cut = one.Value[:cut], true
			}
			v.Values = append(v.Values, one)
		}
		v.Holds = texts(s.Marks, "")
		out = append(out, v)
	}
	return out, nil
}

// Empty empties a storage that the extension asks for.
func (x *Keeper) Empty(name, area string) error {
	all, err := x.Storage(name)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(all, func(v StorageView) bool { return v.Area == area }) {
		return errors.New("there is no such storage")
	}
	return x.changing(func() error {
		x.Host.Put(extension.Saved{Area: area})
		return nil
	})
}

// changing has f change what is stored, and saves it.
func (x *Keeper) changing(f func() error) error {
	if x.File != nil {
		x.File.Lock()
		defer x.File.Unlock()
		if x.File.taken {
			return errTaken
		}
		x.again() // another may have changed it since it was read
	}
	x.smu.Lock()
	unread, done := x.unread, x.done
	x.smu.Unlock()
	switch {
	case done:
		return errTaken
	case unread:
		return errUnread
	}
	err := f()
	x.saveStorage() // the person waits for it to be gone
	return err
}

// Met is what the app takes to iCloud: Doc in place of what it brought from
// there, if Upload.
type Met struct {
	Doc    string `json:"doc,omitempty"`
	Upload bool   `json:"upload,omitempty"`
}

// Meet puts the storages in iCloud, as the app found them there ("": none yet),
// together with those here.
func (x *Keeper) Meet(theirs string) (m Met, err error) {
	if !Cloud {
		return m, errors.New("there is no iCloud on this device")
	}
	x.stored()
	x.mu.Lock()
	asked := extension.Asks(x.sources())
	x.mu.Unlock()
	err = x.changing(func() error {
		doc, upload, err := x.Host.Meet([]byte(theirs), asked)
		if upload {
			m = Met{string(doc), true}
		}
		return err
	})
	return m, err
}

func texts(marks []extension.Mark, me string) []string {
	var out []string
	for _, m := range marks {
		out = append(out, m.Text(match.ExtensionKey(me)))
	}
	return out
}
