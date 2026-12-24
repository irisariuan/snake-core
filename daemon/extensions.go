package daemon

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/worker"
	"github.com/irisariuan/snake-core/shared/match"
)

// Extensions (package shared/extension). Their code is in the settings, which
// may come from another device; which code may run is in a file of this device,
// which is in no answer to a computer that manages this one. Code that changed
// waits for a new yes, and counts as an extension that failed until then.
//
// API, for the apps here only:
//
//	GET    /v1/extensions                -> [ExtensionView]
//	GET    /v1/extensions/{name}/lines   -> {"code","lines"} the code as a person reads it who
//	                                     is asked to allow it, with what changed since "before"
//	POST   /v1/extensions/{name}/allow   {"code"} the code the person saw and
//	                                     allows; 409 when it is another by now
//	DELETE /v1/extensions/{name}/allow   it runs no more
//	GET    /v1/extensions/{name}/log     -> [{"time","text","problem"}]
//	DELETE /v1/extensions/{name}/log     forgets it
//	POST   /v1/extensions/check          {"code"} -> Trial, with "info" or "error"
//	POST   /v1/extensions/try            {"code"} and what to try it with -> Trial:
//	                                     "record": {"name","reverse_name","dst","network","app","lookup","time"},
//	                                     one of GET /v1/records;
//	                                     "function":"request" or "answer" and "live": the id of a request
//	                                     whose contents are kept; or, typed by hand,
//	                                     "connection", or "function","message","body"
//
// The calls that change something answer with the list. The last two run code
// that is not saved and may not run yet, for the person who writes it: what it
// answers has no effect.

// allowedFile is next to the settings.
const allowedFile = "extensions-allowed.json"

// ExtensionStatus says how an extension does, without a word of its own.
type ExtensionStatus struct {
	Name    string `json:"name"`
	Allowed bool   `json:"allowed"`
	// Paused is until when it rests, as it failed several times in a row.
	Paused *time.Time `json:"paused,omitempty"`
}

// ExtensionView is an extension for the app.
type ExtensionView struct {
	ExtensionStatus
	Code string `json:"code"`
	// Before is the code that was allowed last, when that is another.
	Before *string `json:"before,omitempty"`
	// Problem is why its last answer is missing.
	Problem string `json:"problem,omitempty"`
}

// allowedCode is the code of an extension that may run.
type allowedCode struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

// allowedLock is held to change the file while nothing is routed. Once a
// Daemon has it, only that one may.
type allowedLock struct {
	sync.Mutex
	taken bool
}

// handOver gives the file to d, which reads again what was changed while it
// started; nil: it is over.
func (l *allowedLock) handOver(d *Daemon) {
	l.Lock()
	defer l.Unlock()
	l.taken = d != nil
	if d != nil && d.ext != nil {
		d.ext.reread()
	}
}

type extensions struct {
	path string
	host *extension.Host
	logf func(string, ...any)
	// changed is called, without mu, when other code runs than before.
	changed func()

	// file, if not nil, is held to change the file, which others change too.
	file *allowedLock

	order   sync.Mutex // so that the newest settings come last (follow)
	mu      sync.Mutex
	all     []config.Extension     // as saved, for the apps
	applied []config.Extension     // those of the policies that are in force
	allowed map[string]allowedCode // by match.ExtensionKey
	bad     error                  // the file cannot be read: nothing runs
}

// readExtensions reads which may run, without anything to run them.
func readExtensions(path string, logf func(string, ...any)) *extensions {
	x := &extensions{path: filepath.Join(filepath.Dir(path), allowedFile), logf: logf}
	x.bad = x.load()
	return x
}

func newExtensions(path string, logf func(string, ...any)) *extensions {
	x := readExtensions(path, logf)
	if x.bad != nil {
		logf("extensions: which ones may run cannot be read, so none does: %v", x.bad)
	}
	limits, on := extension.Computer, extension.Engine(nil)
	if runtime.GOOS == "ios" || runtime.GOOS == "android" {
		// An app cannot start a process there, and is without rights itself.
		limits = extension.Phone
		on = extension.NewLocal(limits)
	} else if self, err := os.Executable(); err != nil {
		logf("extensions: %v", err)
		on = extension.NewProcess(limits, func() (extension.Worker, error) { return extension.Worker{}, err })
	} else {
		on = worker.New(self, false, workerLog(logf))
	}
	// That one rests is in the status and not in the log, which a computer that
	// manages this one can read.
	x.host = extension.NewHost(on, limits, nil)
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

func (x *extensions) load() error {
	x.allowed = map[string]allowedCode{}
	st, err := os.Stat(x.path)
	if err == nil {
		lastAllowed.Lock()
		defer lastAllowed.Unlock()
		if l := &lastAllowed; l.of != nil && l.path == x.path && os.SameFile(l.info, st) && l.info.Size() == st.Size() && l.info.ModTime().Equal(st.ModTime()) {
			x.allowed = l.of
			return nil
		}
	}
	b, err := os.ReadFile(x.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var all []allowedCode
	if err := json.Unmarshal(b, &all); err != nil {
		return err
	}
	for _, a := range all {
		x.allowed[match.ExtensionKey(a.Name)] = a
	}
	if st != nil {
		lastAllowed.path, lastAllowed.info, lastAllowed.of = x.path, st, x.allowed
	}
	return nil
}

// save writes what is allowed. x.mu is held.
func (x *extensions) save(allowed map[string]allowedCode) error {
	all := []allowedCode{}
	for _, e := range x.all { // in their order
		if a, ok := allowed[match.ExtensionKey(e.Name)]; ok {
			all = append(all, a)
		}
	}
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(x.path), ".extensions-*.json") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), x.path)
}

func (x *extensions) mayRun(e config.Extension) bool {
	a, ok := x.allowed[match.ExtensionKey(e.Name)]
	return ok && a.Code == e.Code
}

// follow is set with the newest settings, also when several change at once.
func (x *extensions) follow(newest func() *config.Config) {
	if x == nil { // a Daemon that was not started (tests)
		return
	}
	x.order.Lock()
	defer x.order.Unlock()
	x.set(newest())
}

// apply is follow when the policies of cfg come into force. Until then those
// before go on with the extensions they had, also with one that is gone from
// the settings.
func (x *extensions) apply(cfg *config.Config, newest func() *config.Config) {
	if x == nil {
		return
	}
	x.order.Lock()
	defer x.order.Unlock()
	x.mu.Lock()
	x.applied = cfg.Extensions
	x.mu.Unlock()
	x.set(newest())
}

// reread reads which may run again, as others may have changed that.
func (x *extensions) reread() {
	x.mu.Lock()
	x.bad = x.load()
	x.give()
	x.mu.Unlock()
	if x.changed != nil {
		x.changed()
	}
}

// set has the extensions of cfg run, those that may.
func (x *extensions) set(cfg *config.Config) {
	x.mu.Lock()
	x.all = cfg.Extensions
	x.give()
	x.mu.Unlock()
	if x.changed != nil {
		x.changed()
	}
}

// give tells the host. x.mu is held.
func (x *extensions) give() {
	list := make([]extension.Source, 0, len(x.all))
	for _, e := range slices.Concat(x.all, x.applied) { // the first of a name counts
		list = append(list, extension.Source{Name: e.Name, Code: e.Code, Allowed: x.mayRun(e)})
	}
	x.host.Set(list)
}

func (x *extensions) close() {
	if x != nil {
		x.host.Close()
	}
}

// ask is who says how they would answer.
func (x *extensions) ask() engine.AskExtension {
	if x == nil {
		return nil
	}
	return func(name string, c extension.Connection) (extension.Verdict, error) {
		if x.mayAsk(name) {
			x.warm()
		}
		return x.host.Look(name, c)
	}
}

func (x *extensions) mayAsk(name string) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return slices.ContainsFunc(x.all, func(e config.Extension) bool {
		return match.ExtensionKey(e.Name) == match.ExtensionKey(name) && x.mayRun(e)
	})
}

var (
	errNoExtension    = errors.New("there is no such extension")
	errTaken          = errors.New("routing is starting: try it again")
	errOtherExtension = errors.New("the code of the extension changed meanwhile: look at it again")
)

// allow lets the extension run with code, which the person saw; nil: it runs
// no more. On this device only.
func (x *extensions) allow(name string, code *string) error {
	err := func() error {
		if x.file != nil {
			x.file.Lock()
			defer x.file.Unlock()
			if x.file.taken {
				return errTaken
			}
		}
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.file != nil {
			x.bad = x.load()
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
				next[key] = allowedCode(e)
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
		return nil
	}()
	if x.changed != nil {
		x.changed()
	}
	return err
}

func (x *extensions) statusOf(e config.Extension) (ExtensionStatus, string) {
	s := ExtensionStatus{Name: e.Name, Allowed: x.mayRun(e)}
	if x.host == nil { // only read
		return s, ""
	}
	st := x.host.State(e.Name)
	if !st.Paused.IsZero() {
		s.Paused = &st.Paused
	}
	return s, st.Problem
}

func (x *extensions) status() (out []ExtensionStatus) {
	if x == nil { // a Daemon that was not started (tests)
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

func (x *extensions) views() []ExtensionView {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := []ExtensionView{}
	for _, e := range x.all {
		v := ExtensionView{Code: e.Code}
		v.ExtensionStatus, v.Problem = x.statusOf(e)
		if a, ok := x.allowed[match.ExtensionKey(e.Name)]; ok && !v.Allowed {
			v.Before = &a.Code
		}
		out = append(out, v)
	}
	return out
}

// CodeView is the code of an extension for the person who may allow it.
type CodeView struct {
	Code  string            `json:"code"` // what to allow
	Lines []extension.Shown `json:"lines"`
}

func (x *extensions) lines(name string) (CodeView, error) {
	for _, v := range x.views() { // not under x.mu: it can take a while
		if match.ExtensionKey(v.Name) == match.ExtensionKey(name) {
			return CodeView{v.Code, extension.CodeLines(v.Code, v.Before)}, nil
		}
	}
	return CodeView{}, errNoExtension
}

// statusFor is the status for who asks: a computer that manages this one does
// not learn which extensions the person here allowed.
func statusFor(r *http.Request, d api) Status {
	s := d.Status()
	if control.FromController(r) {
		s.Extensions = nil
	}
	return s
}

func (d *Daemon) withExtensions(f func(*extensions)) { f(d.ext) }

func (d *Daemon) connectionOf(f decide.Flow) extension.Connection { return d.eng.ConnectionOf(f) }

func (o *Offline) connectionOf(f decide.Flow) extension.Connection { return engine.ConnectionOf(f) }

// withExtensions reads them for each call: a helper that ran since may have
// changed the file. A process starts only when one is asked something.
func (o *Offline) withExtensions(f func(*extensions)) {
	x := newExtensions(o.path, func(string, ...any) {}) // the app asks often
	defer x.close()
	x.file = o.ext
	x.set(o.Config())
	f(x)
}

// warm waits until the process of the extensions is there: it is new for each
// call here, and a slow machine takes longer to start it than a question may.
func (x *extensions) warm() {
	if x.file == nil {
		return // the process of a Daemon
	}
	for range 5 {
		if t := x.host.Check(""); t.Err == nil || t.Err.Kind != extension.Busy {
			return
		}
	}
}

// keepExtensions puts back the extensions that settings sent as body lack
// because the app does not know them. One that removes the last sends an empty
// list.
func keepExtensions(body []byte, was, now *config.Config) {
	var sent struct{ Extensions *json.RawMessage }
	if len(was.Extensions) > 0 && json.Unmarshal(body, &sent) == nil && sent.Extensions == nil {
		now.Extensions = was.Extensions
	}
}

// trialMax is the longest question to try code with: the code and a body, which
// grow in JSON.
const trialMax = 8 << 20

// Trial is what code that was only tried did.
type Trial struct {
	// One of these three is set, unless Error is.
	Info    *extension.Info    `json:"info,omitempty"`
	Verdict *extension.Verdict `json:"verdict,omitempty"`
	Change  *TrialChange       `json:"change,omitempty"`
	// Lines show what the code was asked about and, for a message, what
	// became of it. Of one that the code answered itself, only the answer.
	Lines []extension.Shown `json:"lines,omitempty"`
	// Body says why the message has no body, or less than all of it: as
	// inspect.Draft.BodyState, or "long": it is longer than one that a script
	// gets.
	Body string `json:"body_state,omitempty"`
	// Edited: Snake had changed the message, maybe with this extension, before
	// it was kept.
	Edited bool             `json:"edited,omitempty"`
	Log    []string         `json:"log"`
	Error  *extension.Error `json:"error,omitempty"`
}

// TrialChange is extension.Change. Without Body the message keeps its own.
type TrialChange struct {
	Block   bool              `json:"block,omitempty"`
	Reply   bool              `json:"reply,omitempty"`
	Message extension.Message `json:"message"`
	Body    *string           `json:"body,omitempty"`
}

func trialOf(t extension.Trial, set func(*Trial)) Trial {
	out := Trial{Log: append([]string{}, t.Log...), Error: t.Err}
	if t.Err == nil {
		set(&out)
	}
	return out
}

func extensionRoutes(mux *http.ServeMux, d api) {
	route := func(pattern string, f func(w http.ResponseWriter, r *http.Request, x *extensions)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if control.FromController(r) { // controlled does not let them come here either
				fail(w, http.StatusForbidden, onlyHere)
				return
			}
			d.withExtensions(func(x *extensions) { f(w, r, x) })
		})
	}
	read := func(w http.ResponseWriter, r *http.Request, to any) bool {
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, trialMax)).Decode(to)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
		}
		return err == nil
	}
	allow := func(w http.ResponseWriter, x *extensions, name string, code *string) {
		switch err := x.allow(name, code); {
		case errors.Is(err, errNoExtension):
			fail(w, http.StatusNotFound, err.Error())
		case errors.Is(err, errOtherExtension):
			fail(w, http.StatusConflict, err.Error())
		case errors.Is(err, errTaken):
			fail(w, http.StatusServiceUnavailable, err.Error())
		case err != nil:
			fail(w, http.StatusInternalServerError, err.Error())
		default:
			writeJSON(w, x.views())
		}
	}
	route("GET /v1/extensions", func(w http.ResponseWriter, r *http.Request, x *extensions) { writeJSON(w, x.views()) })
	route("GET /v1/extensions/{name}/lines", func(w http.ResponseWriter, r *http.Request, x *extensions) {
		v, err := x.lines(r.PathValue("name"))
		if err != nil {
			fail(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, v)
	})
	route("POST /v1/extensions/{name}/allow", func(w http.ResponseWriter, r *http.Request, x *extensions) {
		var q struct{ Code *string }
		if !read(w, r, &q) {
			return
		}
		if q.Code == nil {
			fail(w, http.StatusBadRequest, "say which code may run")
			return
		}
		allow(w, x, r.PathValue("name"), q.Code)
	})
	route("DELETE /v1/extensions/{name}/allow", func(w http.ResponseWriter, r *http.Request, x *extensions) {
		allow(w, x, r.PathValue("name"), nil)
	})
	route("GET /v1/extensions/{name}/log", func(w http.ResponseWriter, r *http.Request, x *extensions) {
		writeJSON(w, x.host.Log(r.PathValue("name")))
	})
	route("DELETE /v1/extensions/{name}/log", func(w http.ResponseWriter, r *http.Request, x *extensions) {
		x.host.ClearLog(r.PathValue("name"))
		writeJSON(w, x.views())
	})
	route("POST /v1/extensions/check", func(w http.ResponseWriter, r *http.Request, x *extensions) {
		var q struct{ Code string }
		if read(w, r, &q) {
			x.warm()
			t := x.host.Check(q.Code)
			writeJSON(w, trialOf(t, func(o *Trial) { o.Info = &t.Info }))
		}
	})
	route("POST /v1/extensions/try", func(w http.ResponseWriter, r *http.Request, x *extensions) {
		var q trialQuestion
		if !read(w, r, &q) {
			return
		}
		out, err := q.try(d, x)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, out)
	})
}

// trialQuestion is code to try, and what with.
type trialQuestion struct {
	Code       string
	Record     *triedRecord
	Connection *extension.Connection
	Function   string
	Live       uint64
	Message    *extension.Message
	Body       *string // of the message
}

// triedRecord is what matters of an engine.Record.
type triedRecord struct {
	Time               time.Time
	Name, Dst, Network string
	ReverseName        string `json:"reverse_name"`
	App                config.App
	Lookup             bool
}

func (q *trialQuestion) try(d api, x *extensions) (Trial, error) {
	c, m, state, edited := q.Connection, q.Message, "", false
	at := time.Now()
	switch {
	case q.Record != nil:
		f, err := q.Record.flow()
		if err != nil {
			return Trial{}, err
		}
		if !q.Record.Time.IsZero() {
			at = q.Record.Time.Local()
		}
		known := d.connectionOf(f)
		c = &known
	case c == nil && q.Function != extension.OnRequest && q.Function != extension.OnAnswer:
		return Trial{}, errors.New("say what to try it with")
	case c == nil && q.Live != 0:
		e, ok := d.mitmProxy().Hub.Event(q.Live)
		if !ok {
			return Trial{}, errors.New("this request is no longer kept")
		}
		kept, body, err := e.Message(q.Function == extension.OnAnswer)
		if err != nil {
			return Trial{}, err
		}
		m, state, edited = &kept, body, e.Edited
	case c == nil && m == nil:
		return Trial{}, errors.New("say what to try it with")
	case c == nil:
		m.Body = q.Body
	}
	if m != nil && m.Body != nil {
		if most, _ := x.host.Bodies(); len(*m.Body) > most {
			m.Body, state = nil, "long"
		}
	}
	x.warm()
	if c != nil {
		c.At(at)
		t := x.host.TryConnection(q.Code, *c)
		out := trialOf(t, func(o *Trial) { o.Verdict = &t.Connection })
		out.Lines = extension.ConnectionLines(*c)
		return out, nil
	}
	*m = extension.Clean(*m)
	t := x.host.TryMessage(q.Code, q.Function, *m)
	var after *extension.Message
	was := *m
	out := trialOf(t, func(o *Trial) {
		now := t.Message
		o.Change = &TrialChange{now.Block, now.Reply, now.Message, now.Message.Body}
		if now.Reply {
			was = now.Message
		} else if !now.Block {
			if now.Message.Body == nil {
				now.Message.Body = m.Body
			}
			after = &now.Message
		}
	})
	out.Lines, out.Body, out.Edited = extension.MessageLines(was, after), state, edited
	return out, nil
}

func (r *triedRecord) flow() (decide.Flow, error) {
	f := decide.Flow{App: r.App, Network: r.Network, Lookup: r.Lookup, Port: 443}
	if r.Name != "" {
		f.Names = []string{r.Name}
	}
	if r.ReverseName != "" {
		f.Reverse = []string{r.ReverseName}
	}
	if r.Lookup { // Dst is the server that was asked
		f.Network = ""
		return f, nil
	}
	dst, err := netip.ParseAddrPort(r.Dst)
	if err != nil {
		return f, errors.New("the address of the connection cannot be read")
	}
	f.Dst, f.Port = dst.Addr(), dst.Port()
	return f, nil
}
