// Package keep keeps which extensions may run on this device, runs those, and
// serves them to the app: for the client core and for the router (snake).
//
// The code of extensions (package extension) is in the settings, which may come
// from another device; which code may run is in a file of this device. Code that
// changed waits for a new yes, and counts as an extension that failed until
// then.
package keep

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	"github.com/irisariuan/snake-core/shared/extension/worker"
	"github.com/irisariuan/snake-hiss/match"
)

// AllowedFile is next to the settings.
const AllowedFile = "extensions-allowed.json"

// Status says how an extension does, without a word of its own.
type Status struct {
	Name    string `json:"name"`
	Allowed bool   `json:"allowed"`
	// Watch: it only watches (extension.Source.Watch), or did with the code
	// that was allowed last.
	Watch bool `json:"watch,omitempty"`
	// Paused is until when it rests, as it failed several times in a row.
	Paused *time.Time `json:"paused,omitempty"`
}

// View is an extension for the app.
type View struct {
	Status
	Code string `json:"code"`
	// Before is the code that was allowed last, when that is another.
	Before *string `json:"before,omitempty"`
	// Problem is why its last answer is missing.
	Problem string `json:"problem,omitempty"`
	// Wishes are what it asks for beyond its answers.
	Wishes []WishView `json:"wishes,omitempty"`
	// Closed: its network is open for the person, or it changes pages, but not
	// for now, as the extension could know more than they were told (Lines says
	// what).
	Closed bool `json:"closed,omitempty"`
}

// WishView is a wish for the app, with a switch unless Kind is "except".
type WishView struct {
	extension.Wish
	Text string `json:"text"`
	Open bool   `json:"open,omitempty"`
}

// allowedCode is the code of an extension that may run.
type allowedCode struct {
	Name string `json:"name"`
	Code string `json:"code"`
	Grant
	// Functions are those that the code has.
	Functions []string `json:"functions,omitempty"`
}

// Grant is what the person allows besides the code itself.
type Grant struct {
	// Open are the doors (extension.Wish.Door).
	Open []string `json:"open,omitempty"`
	// Told is what they were told that it could know (CodeView.Knows).
	Told []extension.Mark `json:"told,omitempty"`
	// Watch: it runs, but nothing comes of what it answers.
	Watch bool `json:"watch,omitempty"`
}

// allowedFile is what AllowedFile holds. Those before marks were only the list.
type allowedFile struct {
	// Mark is the file's own number on the disk, where marked: 0 elsewhere.
	Mark    uint64        `json:"mark,omitempty"`
	Allowed []allowedCode `json:"allowed"`
	// Watched are those that only watch. Not among the others: a version of
	// Snake before that would have them do what they say.
	Watched []allowedCode `json:"watched,omitempty"`
}

// marked: a backup or a move to a new device takes the files of apps along
// here. A copy of the file has another number, so nothing in it is allowed:
// each device asks for itself. (Apple calls leaving a file out of backups only
// a hint, and some Android devices move it although the app says no.) Not
// elsewhere: a router may keep its files on a disk whose numbers do not last.
var marked = runtime.GOOS == "darwin" || runtime.GOOS == "ios" || runtime.GOOS == "android"

func markOf(st os.FileInfo) uint64 {
	if !marked || st == nil {
		return 0
	}
	return number(st)
}

// File is held to change the file by those that read it for each call, while
// nothing is routed. Once a Keeper that stays has it, only that one may.
type File struct {
	sync.Mutex
	taken bool
}

// HandOver gives the file to x, which reads again what was changed while it
// started, or takes it back (taken false).
func (l *File) HandOver(taken bool, x *Keeper) {
	l.Lock()
	defer l.Unlock()
	l.taken = taken
	if taken && x != nil {
		x.Reread()
	}
}

// Keeper keeps the extensions of a device and says which may run. One of Read is
// only for Status, Views and Lines. A nil one is for Status, Follow, Apply, Look
// and Close: a program that was not started has none.
type Keeper struct {
	path string
	// Host runs them; nil after Read.
	Host *extension.Host
	logf func(string, ...any)
	// Changed is called, without mu, when other code runs than before.
	Changed func()

	// File, if not nil, is held to change the file, which others change too.
	File *File

	order   sync.Mutex // so that the newest settings come last (follow)
	mu      sync.Mutex
	all     []config.Extension     // as saved, for the apps
	applied []config.Extension     // those of the policies that are in force
	allowed map[string]allowedCode // by match.ExtensionKey
	bad     error                  // the file cannot be read: nothing runs
	started bool                   // Set was called

	loaded  sync.Once // the storages
	storage string    // their file
	was     os.FileInfo
	delay   time.Duration // before it is written
	retry   time.Duration // after that failed
	size    int64         // of the file
	wmu     sync.Mutex
	smu     sync.Mutex // never held while anything else is taken
	dirty   bool
	over    bool // closed
	closing sync.Once
	done    bool        // it has saved for the last time
	unread  bool        // the file is there but could not be read
	later   *time.Timer // writes it
}

// Read reads which of all may run from dir, without anything to run them.
func Read(dir string, all []config.Extension, logf func(string, ...any)) *Keeper {
	x := &Keeper{path: filepath.Join(dir, AllowedFile), logf: logf, all: all}
	x.storage = filepath.Join(dir, StorageFile)
	x.bad = x.load()
	return x
}

// New is Read with a process that runs them (on phones: without one). small:
// this device has little memory, as routers.
func New(dir string, small bool, logf func(string, ...any)) *Keeper {
	x := Read(dir, nil, logf)
	if x.bad != nil {
		logf("extensions: which ones may run cannot be read, so none does: %v", x.bad)
	}
	limits, on := extension.Computer, extension.Engine(nil)
	if small {
		limits = extension.Phone
	}
	if runtime.GOOS == "ios" || runtime.GOOS == "android" {
		// An app cannot start a process there, and is without rights itself.
		limits = extension.Phone
		on = extension.NewLocal(limits)
	} else if self, err := os.Executable(); err != nil {
		logf("extensions: %v", err)
		on = extension.NewProcess(limits, func() (extension.Worker, error) { return extension.Worker{}, err })
	} else {
		on = worker.New(self, small, workerLog(logf))
	}
	// That one rests is in the status and not in the log, which a computer that
	// manages this one can read.
	x.Host = extension.NewHost(on, limits, nil)
	if Cloud {
		x.Host.KeepsCloud()
	}
	delay := 2 * time.Second
	switch {
	case small:
		delay = time.Minute // for the flash memory of a router
	case limits == extension.Phone:
		delay = 20 * time.Second
	}
	x.delay, x.retry = delay, time.Minute
	return x
}

// workerLog passes on what the worker itself reports. Anything else there may
// be from a script.
func workerLog(logf func(string, ...any)) io.Writer {
	return writerFunc(func(b []byte) {
		s := bufio.NewScanner(strings.NewReader(string(b)))
		for s.Scan() {
			if strings.HasPrefix(s.Text(), "extensions: ") {
				logf("%s", s.Text())
			}
		}
	})
}

type writerFunc func([]byte)

func (f writerFunc) Write(b []byte) (int, error) { f(b); return len(b), nil }

// lastAllowed is what was read last: while nothing is routed the status, which
// apps ask for often, reads it each time. Nobody changes the map; the file is
// always replaced by a new one.
var lastAllowed struct {
	sync.Mutex
	path string
	info os.FileInfo
	of   map[string]allowedCode
}

func (x *Keeper) load() error {
	x.allowed = map[string]allowedCode{}
	file, err := os.Open(x.path) // the number and the contents are of the same one
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	st, err := file.Stat()
	if err == nil {
		lastAllowed.Lock()
		defer lastAllowed.Unlock()
		if l := &lastAllowed; l.of != nil && l.path == x.path && os.SameFile(l.info, st) && l.info.Size() == st.Size() && l.info.ModTime().Equal(st.ModTime()) {
			x.allowed = l.of
			return nil
		}
	}
	b, err := io.ReadAll(file)
	if err != nil {
		return err
	}
	var f allowedFile
	if bytes.HasPrefix(b, []byte("[")) {
		err = json.Unmarshal(b, &f.Allowed)
	} else {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		return err
	}
	if f.Mark == markOf(st) { // else it was made on another device
		for i := range f.Watched {
			f.Watched[i].Watch = true
		}
		for _, a := range slices.Concat(f.Watched, f.Allowed) {
			x.allowed[match.ExtensionKey(a.Name)] = a
		}
	}
	if st != nil {
		lastAllowed.path, lastAllowed.info, lastAllowed.of = x.path, st, x.allowed
	}
	return nil
}

// save writes what is allowed. x.mu is held.
func (x *Keeper) save(allowed map[string]allowedCode) error {
	f := allowedFile{Allowed: []allowedCode{}}
	for _, e := range x.all { // in their order
		if a, ok := allowed[match.ExtensionKey(e.Name)]; ok && a.Watch {
			f.Watched = append(f.Watched, a)
		} else if ok {
			f.Allowed = append(f.Allowed, a)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(x.path), ".extensions-*.json") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	st, err := tmp.Stat() // the number stays when it is renamed
	var b []byte
	if err == nil {
		f.Mark = markOf(st)
		b, err = json.Marshal(f)
	}
	if err == nil {
		_, err = tmp.Write(b)
	}
	if err == nil {
		err = tmp.Sync() // a file cut short by a power failure would let none run
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), x.path)
}

func (x *Keeper) mayRun(e config.Extension) bool {
	a, ok := x.allowed[match.ExtensionKey(e.Name)]
	return ok && a.Code == e.Code
}

// Follow is Set with the newest settings, also when several change at once.
func (x *Keeper) Follow(newest func() []config.Extension) {
	if x == nil {
		return
	}
	x.order.Lock()
	defer x.order.Unlock()
	x.Set(newest())
}

// Apply is Follow when the policies that ask applied come into force. Until then those
// before go on with the extensions they had, also with one that is gone from
// the settings.
func (x *Keeper) Apply(applied []config.Extension, newest func() []config.Extension) {
	if x == nil {
		return
	}
	x.order.Lock()
	defer x.order.Unlock()
	x.mu.Lock()
	x.applied = applied
	x.mu.Unlock()
	x.Set(newest())
}

// Reread reads which may run again, as others may have changed that.
func (x *Keeper) Reread() {
	x.mu.Lock()
	x.bad = x.load()
	x.again()
	x.give()
	x.mu.Unlock()
	if x.Changed != nil {
		x.Changed()
	}
}

// Set has these extensions run, those that may.
func (x *Keeper) Set(all []config.Extension) {
	x.mu.Lock()
	x.all = all
	if x.File == nil && !x.started {
		// Only at the start: what is taken away can come back until then.
		x.started = true
		x.stored()
		x.Host.Tidy(x.sources())
	}
	x.give()
	x.mu.Unlock()
	if x.Changed != nil {
		x.Changed()
	}
}

// give tells the host. x.mu is held.
func (x *Keeper) give() {
	if x.File == nil { // else only for what needs them: that is new for each call
		x.stored()
	}
	x.Host.Set(x.sources())
}

func (x *Keeper) sources() []extension.Source {
	list := make([]extension.Source, 0, len(x.all))
	for _, e := range slices.Concat(x.all, x.applied) { // the first of a name counts
		s := extension.Source{Name: e.Name, Code: e.Code}
		if s.Allowed = x.mayRun(e); s.Allowed {
			a := x.allowed[match.ExtensionKey(e.Name)]
			s.Open, s.Told, s.Functions, s.Watch = a.Open, a.Told, a.Functions, a.Watch
		}
		list = append(list, s)
	}
	return list
}

// Close ends the process.
func (x *Keeper) Close() {
	if x != nil {
		x.closing.Do(x.close)
	}
}

func (x *Keeper) close() {
	defer func() {
		x.smu.Lock()
		x.done = true
		x.smu.Unlock()
	}()
	x.Host.Close()
	x.smu.Lock()
	x.over = true
	x.smu.Unlock()
	if x.File != nil {
		x.File.Lock()
		defer x.File.Unlock()
		if x.File.taken {
			return // the other one has the file now
		}
	}
	x.saveStorage()
}

// Look is who says how they would answer.
func (x *Keeper) Look() ask.Now {
	if x == nil {
		return ask.Now{}
	}
	ready := func(name string) {
		if x.mayAsk(name) {
			x.stored()
			x.Warm()
		}
	}
	return ask.Now{
		Extension: func(name string, c extension.Connection) (extension.Verdict, error) {
			ready(name)
			return x.Host.Look(name, c)
		},
		Function: func(name, function string, c extension.Connection, args []extension.Given) (extension.Called, error) {
			ready(name)
			return x.Host.LookCall(name, function, c, args)
		},
	}
}

func (x *Keeper) mayAsk(name string) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return slices.ContainsFunc(x.all, func(e config.Extension) bool {
		return match.ExtensionKey(e.Name) == match.ExtensionKey(name) && x.mayRun(e)
	})
}

var (
	errNoExtension    = errors.New("there is no such extension")
	errDoor           = errors.New("this cannot be opened")
	errTaken          = errors.New("routing is starting: try it again")
	errOtherExtension = errors.New("the code of the extension changed meanwhile: look at it again")
)

// find gives an extension of the settings. x.mu is held.
func (x *Keeper) find(name string) (e config.Extension, ok bool) {
	for _, e := range x.all {
		if match.ExtensionKey(e.Name) == match.ExtensionKey(name) {
			return e, true
		}
	}
	return e, false
}

// Allow is AllowWith without anything but its answers.
func (x *Keeper) Allow(name string, code *string) error { return x.AllowWith(name, code, Grant{}) }

// AllowWith lets the extension run with code, which the person saw, and with
// the doors of g; nil: it runs no more. On this device only.
func (x *Keeper) AllowWith(name string, code *string, g Grant) error {
	var functions []string
	fresh := false
	if code != nil {
		var err error
		if g, err = g.of(*code); err != nil {
			return err
		}
		x.Warm()
		functions = x.Host.Check(*code).Info.Functions // if it does not run, none
	}
	err := func() error {
		if x.File != nil {
			x.File.Lock()
			defer x.File.Unlock()
			if x.File.taken {
				return errTaken
			}
		}
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.File != nil {
			x.bad = x.load()
			x.stored() // the downloads that are to come again are noted there
			x.again()
			defer x.saveStorage()
		}
		// If the file could not be read, the person decides anew.
		key := match.ExtensionKey(name)
		next := map[string]allowedCode{}
		found := false
		for _, e := range x.all {
			k := match.ExtensionKey(e.Name)
			if a, ok := x.allowed[k]; ok {
				next[k] = a // of one that is gone nothing stays (below)
			}
			if k != key {
				continue
			}
			found = true
			if code == nil {
				delete(next, key)
			} else if *code != e.Code {
				return errOtherExtension
			} else {
				fresh = next[key].Code != e.Code
				next[key] = allowedCode{e.Name, e.Code, g, functions}
			}
		}
		if !found {
			return errNoExtension
		}
		for _, e := range x.applied {
			k := match.ExtensionKey(e.Name)
			if a, ok := x.allowed[k]; ok && k != key && !slices.ContainsFunc(x.all, func(o config.Extension) bool { return match.ExtensionKey(o.Name) == k }) {
				next[k] = a // it still runs for the policies in force
			}
		}
		if code == nil { // it ends also if that cannot be written down
			x.allowed = next
			x.give()
		}
		if err := x.save(next); err != nil {
			if code == nil && os.Remove(x.path) == nil {
				// Else it would run again after a restart. The person has to
				// allow the others again.
				x.allowed = map[string]allowedCode{}
				x.give()
				return nil
			}
			return fmt.Errorf("could not save which extensions may run: %w", err)
		}
		x.allowed, x.bad = next, nil
		x.give()
		if fresh {
			x.Host.Anew(name)
		}
		return nil
	}()
	if x.Changed != nil {
		x.Changed()
	}
	return err
}

// of is g with the doors that code asks for only.
func (g Grant) of(code string) (Grant, error) {
	wishes, _ := extension.Wishes(code)
	out := Grant{Watch: g.Watch}
	for _, door := range g.Open {
		if !slices.ContainsFunc(wishes, func(w extension.Wish) bool { return w.Door == door && w.Kind != extension.WishExcept }) {
			return out, fmt.Errorf("%w: the code does not ask for %q", errDoor, door)
		}
		if !slices.Contains(out.Open, door) {
			out.Open = append(out.Open, door)
		}
		out.Told = g.Told // matters with doors only
	}
	return out, nil
}

func (x *Keeper) statusOf(e config.Extension) (Status, string) {
	s := Status{Name: e.Name, Allowed: x.mayRun(e), Watch: x.allowed[match.ExtensionKey(e.Name)].Watch}
	if x.Host == nil { // only read
		return s, ""
	}
	st := x.Host.State(e.Name)
	if !st.Paused.IsZero() {
		s.Paused = &st.Paused
	}
	return s, st.Problem
}

// Status says how each does.
func (x *Keeper) Status() (out []Status) {
	if x == nil {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, e := range x.all {
		s, _ := x.statusOf(e)
		out = append(out, s)
	}
	return out
}

// Views are the extensions for the app.
func (x *Keeper) Views() []View {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := []View{}
	for _, e := range x.all {
		v := View{Code: e.Code}
		v.Status, v.Problem = x.statusOf(e)
		a, ok := x.allowed[match.ExtensionKey(e.Name)]
		if ok && !v.Allowed {
			v.Before = &a.Code
		}
		wishes, _ := extension.Wishes(e.Code)
		for _, w := range wishes {
			v.Wishes = append(v.Wishes, WishView{w, w.Text(Cloud), v.Allowed && slices.Contains(a.Open, w.Door)})
		}
		if x.Host != nil {
			v.Closed = x.Host.Shut(e.Name)
		}
		out = append(out, v)
	}
	return out
}

// CodeView is the code of an extension for the person who may allow it.
type CodeView struct {
	Code  string            `json:"code"` // what to allow
	Lines []extension.Shown `json:"lines"`
	// Watch is Status.Watch: for changed code, a proposal.
	Watch bool `json:"watch,omitempty"`
	// Wishes are what it asks for. For one with new code those are open that
	// were before, as a proposal.
	Wishes []WishView `json:"wishes,omitempty"`
	// Knows is what it could come to know if all of them were open, and what
	// it knows already: for Grant.Told. Say has it in words. Only for one that
	// could pass it on: to the sites behind its network door or, with Pages, to
	// those that are open, in the requests and pages that it changes.
	Knows []extension.Mark `json:"knows,omitempty"`
	Say   []string         `json:"say,omitempty"`
	Pages bool             `json:"pages,omitempty"`
}

// Lines shows the code of an extension.
func (x *Keeper) Lines(name string) (CodeView, error) {
	for _, v := range x.Views() { // not under x.mu: it can take a while
		if match.ExtensionKey(v.Name) == match.ExtensionKey(name) {
			c := CodeView{Code: v.Code, Lines: extension.CodeLines(v.Code, v.Before), Watch: v.Watch, Wishes: v.Wishes}
			if v.Before != nil {
				x.propose(name, c.Wishes, *v.Before)
			}
			if x.Host != nil && len(v.Wishes) > 0 {
				x.couldKnow(v, &c)
			}
			return c, nil
		}
	}
	return CodeView{}, errNoExtension
}

// propose has those wishes of changed code open that the person opened before,
// in the same words. Not the network if fewer sites are left out now.
func (x *Keeper) propose(name string, wishes []WishView, before string) {
	x.mu.Lock()
	a := x.allowed[match.ExtensionKey(name)]
	x.mu.Unlock()
	was, _ := extension.Wishes(before)
	wider := slices.ContainsFunc(was, func(o extension.Wish) bool {
		return o.Kind == extension.WishExcept && !slices.ContainsFunc(wishes, func(w WishView) bool { return w.Wish == o })
	})
	for i, w := range wishes {
		wishes[i].Open = slices.Contains(a.Open, w.Door) && slices.Contains(was, w.Wish) && !(wider && w.Kind == extension.WishNetwork)
	}
}

// couldKnow fills in what v could come to know with all doors that it asks
// for, and those of the others as they are.
func (x *Keeper) couldKnow(v View, c *CodeView) {
	x.Warm()
	x.stored()
	me := extension.Party{Name: v.Name, Functions: x.Host.Check(v.Code).Info.Functions}
	me.Declares, _ = extension.Declares(v.Code)
	for _, w := range v.Wishes {
		me.Open = append(me.Open, w.Wish)
	}
	c.Pages = me.Passes()
	if !c.Pages && !slices.ContainsFunc(me.Open, func(w extension.Wish) bool { return w.Kind == extension.WishNetwork }) {
		return
	}
	all := []extension.Party{me}
	x.mu.Lock()
	for _, e := range x.all {
		a, ok := x.allowed[match.ExtensionKey(e.Name)]
		if !ok || a.Code != e.Code || match.ExtensionKey(e.Name) == match.ExtensionKey(v.Name) {
			continue
		}
		p := extension.Party{Name: e.Name, Functions: a.Functions, Watch: a.Watch}
		p.Declares, _ = extension.Declares(e.Code)
		if len(a.Open) > 0 {
			wishes, _ := extension.Wishes(e.Code)
			for _, w := range wishes {
				if slices.Contains(a.Open, w.Door) {
					p.Open = append(p.Open, w)
				}
			}
		}
		all = append(all, p)
	}
	x.mu.Unlock()
	know := extension.Learn(all, x.Host.Marks())[match.ExtensionKey(v.Name)]
	for _, m := range x.Host.Knows(v.Name) {
		know[m] = true
	}
	c.Knows = know.Sorted()
	c.Say = texts(c.Knows, v.Name)
}

// Warm waits until the process of the extensions is there: it is new for each
// call here, and a slow machine takes longer to start it than a question may.
func (x *Keeper) Warm() {
	if x.File == nil {
		return // the process stays
	}
	for range 5 {
		if t := x.Host.Check(""); t.Err == nil || t.Err.Kind != extension.Busy {
			return
		}
	}
}
