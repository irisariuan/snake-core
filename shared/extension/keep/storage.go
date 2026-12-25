package keep

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/match"
)

// StorageFile, next to the settings, has the storages of extensions.
const StorageFile = "extensions-storage.json"

// Cloud: storages that ask for it are in the person's iCloud here.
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
func (x *Keeper) stored() { x.loaded.Do(x.loadStorage) }

// again reads them again if someone else changed the file since.
func (x *Keeper) again() {
	x.smu.Lock()
	same := x.dirty || x.storage == "" || sameFile(x.was, x.look())
	x.smu.Unlock()
	if !same {
		x.loadStorage()
	}
}

func (x *Keeper) look() os.FileInfo {
	st, _ := os.Stat(x.storage)
	return st
}

func sameFile(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

func (x *Keeper) loadStorage() {
	x.smu.Lock()
	x.storage = filepath.Join(filepath.Dir(x.path), StorageFile)
	x.was = x.look()
	x.smu.Unlock()
	var k extension.Kept
	b, err := os.ReadFile(x.storage)
	if err == nil {
		err = json.Unmarshal(b, &k)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// Kept aside, as the next change writes a new one.
		x.logf("extensions: what they stored cannot be read, so they start without it: %v", err)
		os.Rename(x.storage, x.storage+".bad")
		k = extension.Kept{}
	}
	x.Host.Load(k, func() {
		x.smu.Lock()
		defer x.smu.Unlock()
		x.dirty = true
		if x.later == nil && !x.over {
			x.later = time.AfterFunc(x.delay, x.saveStorage)
		}
	})
}

// saveStorage writes them if they changed. Several changes are written
// together.
func (x *Keeper) saveStorage() {
	x.wmu.Lock()
	defer x.wmu.Unlock()
	x.smu.Lock()
	dirty := x.dirty
	x.dirty = false
	if x.later != nil {
		x.later.Stop()
		x.later = nil
	}
	x.smu.Unlock()
	if !dirty {
		return
	}
	b, err := json.Marshal(x.Host.Keep())
	if err == nil {
		err = replace(x.storage, b)
	}
	if err != nil {
		x.logf("extensions: could not save what they stored: %v", err)
		return
	}
	x.smu.Lock()
	x.was = x.look()
	x.smu.Unlock()
}

// replace puts a new file in place of path, for this user only.
func replace(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".extensions-*.json") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err == nil {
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

// tidy empties the own storages of extensions that are gone. Only at the
// start: one that is taken away can come back until then.
func (x *Keeper) tidy(names map[string]bool) {
	for _, s := range x.Host.Keep().Stores {
		_, name, own := strings.Cut("/"+s.Area, "/own/")
		if own && !names[name] {
			x.Host.Put(extension.Saved{Area: s.Area})
		}
	}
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
	if x.File != nil {
		x.File.Lock()
		defer x.File.Unlock()
		if x.File.taken {
			return errTaken
		}
	}
	x.Host.Put(extension.Saved{Area: area})
	x.saveStorage() // the person waits for it to be gone
	return nil
}

func texts(marks []extension.Mark, me string) []string {
	var out []string
	for _, m := range marks {
		out = append(out, m.Text(match.ExtensionKey(me)))
	}
	return out
}
