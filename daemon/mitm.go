package daemon

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/keep"
	"github.com/irisariuan/snake-core/shared/inspect"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
	"github.com/irisariuan/snake-core/shared/parsed"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// HTTPS interception (config.MITM, package shared/intercept).
//
// API, for the apps here and for those that manage this computer:
//
//	GET    /v1/mitm         -> mitm.Status
//	GET    /v1/mitm/ca      -> {"info","der","profile","probe","probe_name"}; 404: there is none
//
// and for the apps here only, as is changing its settings (setsMITM):
//
//	POST   /v1/mitm/ca      makes a new one -> the same
//	DELETE /v1/mitm/passed  asks the apps that refused the certificate
//	                        again -> mitm.Status
//
// and for the apps here only, as it shows what is in the connections:
//
//	GET    /v1/mitm/live?after=SEQ  -> inspect.Live. Asking has what
//	                        is coming shown as it comes, for a few seconds
//	GET    /v1/mitm/live/{id}  one event with its content -> inspect.Event;
//	                        with ?parsed=1 also "parsed", what to draw of
//	                        it (parsed.Exchange)
//	                        and of the messages of a WebSocket the start of each
//	GET    /v1/mitm/live/{id}/messages/{n}  one of them -> {"message":
//	                        inspect.Message,"parsed":parsed.Body}
//	GET    /v1/mitm/live/{id}/body?of=request&from=N  a piece of its whole
//	                        body, or of=answer -> LiveBody
//	PUT    /v1/mitm/live    {"content":true} keeps headers and bodies too -> inspect.Live
//	DELETE /v1/mitm/live    forgets the events -> inspect.Live
//
// The requests are kept without headers and bodies unless PUT said so, and also
// while nobody asks unless config.MITM.OnlyWatched says no. quiet=1 is for
// helpers before that was so: they looked at what goes through for it only
// while contents were kept. It makes no difference any more.
//
// The authority is made when interception is first switched on. Its key
// stays in a file of this device and is in no answer.

// MITMCA is what an app needs to have the device trust the authority.
type MITMCA struct {
	Info mitm.Info `json:"info"`
	// DER is the certificate (base64), Profile the same as a
	// configuration profile for Apple's systems.
	DER     []byte `json:"der"`
	Profile string `json:"profile"`
	// Probe is a certificate for ProbeName by the authority, as a site's
	// would be, without its key: asked whether it is good, the system says
	// whether it trusts the authority.
	Probe     []byte `json:"probe"`
	ProbeName string `json:"probe_name"`
}

// mitmProbe is a name that no site has (RFC 6761, 6.4).
const mitmProbe = "snake-check.invalid"

// FakeLine answers POST /v1/mitm/fake. Neither Fake nor Line nor Error: the
// line is no fake: line that can be read.
type FakeLine struct {
	Fake    *sitelist.Fake `json:"fake,omitempty"`
	Line    string         `json:"line,omitempty"`
	Error   string         `json:"error,omitempty"`
	Warning string         `json:"warning,omitempty"`
}

type mitmAPI interface {
	mitmProxy() *mitm.Proxy
	mitmWay() mitm.Way // nil: nothing is routed
	Config() *config.Config
	SetConfig(*config.Config) error
	withExtensions(f func(*keep.Keeper))
	connectionOf(f decide.Flow) extension.Connection
}

// phoneMITMConns: a phone gives a VPN little memory, and each intercepted
// connection takes its buffers and two TLS sessions.
const phoneMITMConns = 64

// iosWindow is as much of one paused download as an iPhone keeps in memory:
// iOS ends a VPN that takes about 50 MB. Requests are read all the time, so
// this counts for every site. A smaller one would slow downloads down through
// far tunnels: each gets at most this much in a round trip.
const iosWindow = 512 << 10

// The largest picture the live viewer keeps, in bytes. A few of them are
// kept at once (Hub.Pictures).
const (
	picture      = 4 << 20
	phonePicture = 512 << 10
)

// phoneAway is how long a phone holds requests while Snake is not on the
// screen: the app that makes them has to be.
const phoneAway = 2 * time.Minute

// How much of a large body the live viewer shows, and in what pieces an app
// reads all of it. The apps draw the whole start, and an iPhone's extension
// has little memory.
const (
	bodyStart = 256 << 10
	bodyPiece = 512 << 10
)

// heldAnswer is the longest answer that can be edited while it is paused. (On
// a phone it is less, as for requests.)
const heldAnswer = 1 << 20

func onPhone() bool { return runtime.GOOS == "ios" || runtime.GOOS == "android" }

func newMITM(path string) *mitm.Proxy {
	m := &mitm.Proxy{Path: filepath.Join(filepath.Dir(path), "mitm-ca.pem")}
	files := &content.Store{Free: freeSpace, Dir: func() (string, error) {
		in, name := bodiesIn(path)
		return os.MkdirTemp(in, name+"*") // 0700
	}}
	m.Hub.Files(files, bodyStart)
	if onPhone() {
		m.Limit(phoneMITMConns)
		if runtime.GOOS == "ios" {
			m.Window = iosWindow
		}
		m.Hub.Pictures(phonePicture)
		m.Hub.Away = phoneAway
		m.Hub.Streams = content.CaptureLimit
	} else {
		m.Hub.Pictures(picture)
		m.Hub.Replies = heldAnswer
	}
	return m
}

// bodiesIn is where the folder with the live viewer's large bodies is made,
// and how its name begins. On Apple's systems it is where the user's
// backups do not reach; on others the folder of the settings is as private.
func bodiesIn(path string) (dir, name string) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		h := sha256.Sum256([]byte(filepath.Dir(path)))
		return os.TempDir(), fmt.Sprintf("snake-live-%x-", h[:6])
	}
	return filepath.Dir(path), ".snake-live-"
}

// clearBodies deletes the bodies that a helper left behind when it crashed.
func clearBodies(path string) {
	in, name := bodiesIn(path)
	all, _ := os.ReadDir(in)
	for _, d := range all {
		if d.IsDir() && strings.HasPrefix(d.Name(), name) {
			_ = os.RemoveAll(filepath.Join(in, d.Name()))
		}
	}
}

// LiveBody is a piece of a kept body, Next what to ask with for the one after
// it (0: this is the last).
type LiveBody struct {
	Data []byte `json:"data"`
	Size int64  `json:"size"` // of all that is kept
	Cut  bool   `json:"cut,omitempty"`
	Next int64  `json:"next,omitempty"`
}

func liveBody(h *inspect.Hub, id uint64, sent bool, from int64) (LiveBody, error) {
	b, ok := h.Body(id, sent)
	if !ok || from < 0 || from > b.Size {
		return LiveBody{}, content.ErrGone
	}
	out := LiveBody{Data: make([]byte, min(bodyPiece, b.Size-from)), Size: b.Size, Cut: b.Cut}
	if n, err := b.ReadAt(out.Data, from); n < len(out.Data) {
		return LiveBody{}, cmp.Or(err, io.ErrUnexpectedEOF)
	}
	if end := from + int64(len(out.Data)); end < b.Size {
		out.Next = end
	}
	return out, nil
}

// setMITM has the running helper intercept as cfg says.
func (d *Daemon) setMITM(cfg *config.Config) {
	if d.mitm == nil {
		return
	}
	d.mitm.Hub.KeepUnseen(cfg.MITM.On && !cfg.MITM.OnlyWatched)
	had := d.mitm.CA() != nil
	if err := d.mitm.Configure(cfg.MITM, cfg.Intercepts()); err != nil {
		d.logf("HTTPS interception: %v", err)
	} else if !had && cfg.MITM.On {
		d.logf("HTTPS interception is on, with the certificate authority %s", d.mitm.CA().Info().Subject)
	}
}

func (d *Daemon) mitmProxy() *mitm.Proxy { return d.mitm }

// mitmProxy is made for each call: a helper that ran since may have made
// another authority.
func (o *Offline) mitmProxy() *mitm.Proxy {
	m, cfg := newMITM(o.path), o.Config()
	m.Configure(cfg.MITM, cfg.Intercepts()) // an error is in its status
	return m
}

func mitmRoutes(mux *http.ServeMux, d mitmAPI) {
	status := func(w http.ResponseWriter, m *mitm.Proxy) { writeJSON(w, m.Status()) }
	authority := func(w http.ResponseWriter, ca *mitm.CA) {
		leaf, err := ca.Leaf(mitmProbe)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, MITMCA{Info: ca.Info(), DER: ca.DER, Profile: string(ca.MobileConfig()), Probe: leaf.Certificate[0], ProbeName: mitmProbe})
	}
	mux.HandleFunc("GET /v1/mitm", func(w http.ResponseWriter, r *http.Request) { status(w, d.mitmProxy()) })
	mux.HandleFunc("GET /v1/mitm/ca", func(w http.ResponseWriter, r *http.Request) {
		ca := d.mitmProxy().CA()
		if ca == nil {
			fail(w, http.StatusNotFound, "there is no certificate authority: switch HTTPS interception on first")
			return
		}
		authority(w, ca)
	})
	mux.HandleFunc("POST /v1/mitm/ca", func(w http.ResponseWriter, r *http.Request) {
		ca, err := d.mitmProxy().NewCA()
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		authority(w, ca)
	})
	// For the apps' form of a fake: line (snake-hiss/sitelist, fake.go): {"line"}
	// gives its parts, {"fake"} the line, or in "error" why there is none.
	mux.HandleFunc("POST /v1/mitm/fake", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Line string         `json:"line"`
			Fake *sitelist.Fake `json:"fake"`
		}
		// A body of 64 KB grows in JSON.
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		var a FakeLine
		if q.Fake != nil {
			var line string
			var err error
			if a.Line, err = q.Fake.Line(); err == nil {
				line = a.Line[strings.LastIndexByte(a.Line, '\n')+1:] // a comment may stand in front
				err = config.CheckSiteLine(line)
			}
			if err != nil {
				a = FakeLine{Error: err.Error()}
			} else if l, err := sitelist.Read(line); err == nil {
				a.Warning = l.Warning
			}
		} else if f, ok := sitelist.ReadFake(strings.TrimSpace(q.Line)); ok {
			a.Fake = &f
		}
		writeJSON(w, a)
	})
	// Which sites of a policy, maybe one that is not saved, need interception,
	// and whether they are intercepted: {"policy"} -> []config.NeedSite.
	var needs sync.Mutex // its patterns are compiled
	mux.HandleFunc("POST /v1/mitm/needs", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Policy config.Policy }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		needs.Lock()
		defer needs.Unlock()
		if r.Context().Err() != nil {
			return // nobody waits for it any more
		}
		sites, err := d.Config().MITMNeeds(q.Policy)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, sites)
	})
	// The place blocks of a policy, maybe one that is not saved, and whether each works
	// here: {"policy"} -> []config.Block; {} -> those of all saved ones that have some,
	// {"policies": {ID: []config.Block}}.
	mux.HandleFunc("POST /v1/rules/blocks", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Policy *config.Policy }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		needs.Lock()
		defer needs.Unlock()
		if r.Context().Err() != nil {
			return
		}
		c := d.Config()
		if q.Policy != nil {
			writeJSON(w, append([]config.Block{}, c.Blocks(*q.Policy)...))
			return
		}
		all := map[int][]config.Block{}
		for _, p := range c.Policies {
			if b := c.Blocks(p); len(b) > 0 {
				all[p.ID] = b
			}
		}
		writeJSON(w, map[string]any{"policies": all})
	})
	// Reads the text of a list that policies share (config.MITMList), and
	// writes one as text. Nothing is saved, as with /v1/lists/read.
	mux.HandleFunc("POST /v1/mitm/lists/read", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Text string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		got, err := config.ReadMITMList(q.Text, nil)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, got)
	})
	mux.HandleFunc("POST /v1/mitm/lists/text", func(w http.ResponseWriter, r *http.Request) {
		var l config.MITMList
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&l); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, map[string]string{"text": l.Text()})
	})
	mux.HandleFunc("DELETE /v1/mitm/passed", func(w http.ResponseWriter, r *http.Request) {
		m := d.mitmProxy()
		m.Forget()
		status(w, m)
	})
	mux.HandleFunc("GET /v1/mitm/live", func(w http.ResponseWriter, r *http.Request) {
		var after uint64
		if s := r.URL.Query().Get("after"); s != "" {
			var err error
			if after, err = strconv.ParseUint(s, 10, 64); err != nil {
				fail(w, http.StatusBadRequest, "after must be an event's number")
				return
			}
		}
		writeJSON(w, d.mitmProxy().Hub.After(after))
	})
	mux.HandleFunc("GET /v1/mitm/live/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
		hub := &d.mitmProxy().Hub
		hub.Flush(2 * time.Second) // a body that just ended is on its way to its file
		ev, ok := hub.Event(id)
		if !ok {
			fail(w, http.StatusNotFound, "this is no longer kept")
			return
		}
		starts := make([]inspect.Message, 0, len(ev.Messages))
		for _, m := range ev.Messages {
			starts = append(starts, m.Start())
		}
		ev.Messages = starts
		if r.URL.Query().Get("parsed") == "" {
			writeJSON(w, ev.WithoutData())
			return
		}
		writeJSON(w, struct {
			inspect.Event
			Parsed parsed.Exchange `json:"parsed"`
		}{ev.WithoutData(), parsed.Of(ev)})
	})
	mux.HandleFunc("GET /v1/mitm/live/{id}/messages/{n}", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
		n, _ := strconv.ParseUint(r.PathValue("n"), 10, 64)
		m, ok := d.mitmProxy().Hub.Message(id, n)
		if !ok {
			fail(w, http.StatusNotFound, "this is no longer kept")
			return
		}
		writeJSON(w, struct {
			Message inspect.Message `json:"message"`
			Parsed  *parsed.Body    `json:"parsed,omitempty"`
		}{m, parsed.Message(m)})
	})
	mux.HandleFunc("GET /v1/mitm/live/{id}/body", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
		from, _ := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
		b, err := liveBody(&d.mitmProxy().Hub, id, r.URL.Query().Get("of") == "request", from)
		if err != nil {
			fail(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, b)
	})
	mux.HandleFunc("PUT /v1/mitm/live", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Content bool }
		if !readJSON(w, r, &q) {
			return
		}
		h := &d.mitmProxy().Hub
		h.SetContent(q.Content)
		writeJSON(w, h.After(0))
	})
	mux.HandleFunc("DELETE /v1/mitm/live", func(w http.ResponseWriter, r *http.Request) {
		h := &d.mitmProxy().Hub
		h.Clear()
		writeJSON(w, h.After(0))
	})
}

// holdMITM is for settings that an app sent as body where the person has not agreed yet to
// MITM rules of version 2.1, such as those of a rule list: it only says "mitm_held". What
// the policy had before goes on meanwhile.
func holdMITM(body []byte, was, now *config.Config) {
	if !slices.ContainsFunc(now.Policies, func(p config.Policy) bool { return p.MITMHeld }) {
		return
	}
	var sent struct{ Policies []map[string]json.RawMessage }
	if json.Unmarshal(body, &sent) != nil || len(sent.Policies) != len(now.Policies) {
		return
	}
	room := min(configMax/8, (configMax-len(body))/2)
	for i := range now.Policies {
		p := &now.Policies[i]
		if !p.MITMHeld {
			continue
		}
		w := policyBefore(was, *p)
		// Sent back as it was, it says no more than if it was left out.
		if _, there := sent.Policies[i]["mitm_agreed"]; there && (p.MITMAgreed == nil || !config.SameAgreed(p.MITMAgreed, w.MITMAgreed)) {
			continue
		}
		now.HoldAsked(p, was, w)
		if p.MITMAgreed == nil || w.MITMHeld {
			continue
		}
		// An app sends it back with the settings, which may not get too large.
		size := 0
		for _, t := range p.MITMAgreed.Texts {
			size += len(t)
		}
		if size > room {
			p.MITMAgreed = nil
		} else {
			room -= size
		}
	}
}

const onlyHere = "HTTPS interception can only be changed on the computer itself"

// setsMITM reports whether settings change those of HTTPS interception: it
// is only set on the computer itself.
func setsMITM(was, now *config.Config) bool {
	a, _ := json.Marshal(was.MITM)
	b, _ := json.Marshal(now.MITM)
	if !bytes.Equal(a, b) || !config.SameMITMLists(was.MITMLists, now.MITMLists) {
		return true
	}
	// A policy that is gone takes its list along.
	return slices.ContainsFunc(now.Policies, func(p config.Policy) bool {
		w := policyBefore(was, p)
		return !slices.Equal(w.MITM, p.MITM) || !slices.Equal(w.MITMLists, p.MITMLists) || !config.SameContent(w.Content, p.Content) || w.MITMHeld != p.MITMHeld || !config.SameAgreed(w.MITMAgreed, p.MITMAgreed) || w.MITMAuto != p.MITMAuto || was.TabMark(w) != now.TabMark(p)
	})
}

// policyBefore is what a policy was in the settings before; empty: it is new.
// An id is used again once its policy is gone. An app may give a policy its
// first uid, or leave it out: then the name says whether it is the same.
// Without uids, as before the first sync, only the id does.
func policyBefore(was *config.Config, p config.Policy) config.Policy {
	for _, w := range was.Policies {
		if w.ID == p.ID && (w.UID == p.UID || (w.UID == "" || p.UID == "") && w.Name == p.Name) {
			return w
		}
	}
	return config.Policy{}
}

// keepMITM puts back what settings sent as body lack because the app does not
// know it: KeepBodies, OnlyWatched, AcceptIncoming, the lists that policies share, and
// the policies' own lines, lists and content rules. One that empties a list
// sends it empty; far: a computer that manages this one never does. From there
// what is missing is always what it does not know, as it may change none of this. One that sets KeepBodies,
// OnlyWatched or AcceptIncoming back sends 0 or false. The rules used while new ones wait
// (MITMAgreed) stay as well when they are not sent.
func keepMITM(body []byte, was, now *config.Config, far bool) {
	lists := slices.ContainsFunc(was.Policies, func(p config.Policy) bool { return was.HasTab(p) })
	if len(was.MITMLists) == 0 && !lists && was.MITM.KeepBodies == 0 && !was.MITM.OnlyWatched && !was.MITM.AcceptIncoming && !(far && (was.MITM.ECHAsSent || was.MITM.OpenECH)) {
		return
	}
	var sent struct {
		MITM      map[string]json.RawMessage
		MITMLists json.RawMessage `json:"mitm_lists"`
		Policies  []map[string]json.RawMessage
	}
	if json.Unmarshal(body, &sent) != nil {
		return
	}
	if sent.MITMLists == nil {
		now.MITMLists = was.MITMLists
	}
	if _, there := sent.MITM["keep_bodies"]; !there {
		now.MITM.KeepBodies = was.MITM.KeepBodies
	}
	if _, there := sent.MITM["only_watched"]; !there {
		now.MITM.OnlyWatched = was.MITM.OnlyWatched
	}
	if _, there := sent.MITM["accept_incoming"]; !there {
		now.MITM.AcceptIncoming = was.MITM.AcceptIncoming
	}
	if _, there := sent.MITM["ech_as_sent"]; !there && far {
		now.MITM.ECHAsSent = was.MITM.ECHAsSent
	}
	if _, there := sent.MITM["open_ech"]; !there && far {
		now.MITM.OpenECH = was.MITM.OpenECH
	}
	if len(sent.Policies) != len(now.Policies) {
		return
	}
	defer func() {
		for i := range now.Policies {
			p := &now.Policies[i]
			// Validation takes it away once nothing waits. An app that wants
			// nothing used meanwhile sends it empty.
			if _, there := sent.Policies[i]["mitm_agreed"]; !there && p.MITMHeld {
				if w := policyBefore(was, *p); w.MITMHeld {
					p.MITMAgreed = w.MITMAgreed
				}
			}
		}
	}()
	for i := range now.Policies {
		p := &now.Policies[i]
		_, lines := sent.Policies[i]["mitm"]
		_, content := sent.Policies[i]["content"]
		_, shared := sent.Policies[i]["mitm_lists"]
		_, auto := sent.Policies[i]["mitm_auto"]
		if lines && content && shared && auto {
			continue
		}
		w := policyBefore(was, *p)
		if !auto {
			p.MITMAuto = w.MITMAuto
			p.MITMHeld = p.MITMHeld || w.MITMHeld && p.MITMAuto
		}
		if !shared {
			for _, n := range w.MITMLists {
				if _, ok := now.MITMList(n); ok {
					p.MITMLists = append(p.MITMLists, n)
				}
			}
			p.MITMHeld = p.MITMHeld || w.MITMHeld && len(p.MITMLists) > 0
		}
		if !content {
			p.Content = w.Content
			// It cannot say that rules it does not know count here now.
			p.MITMHeld = p.MITMHeld || w.MITMHeld && len(p.Content) > 0
		}
		if !lines {
			p.MITM = w.MITM
			// Go leaves out empty lines: with rules it says itself whether they wait.
			if _, says := sent.Policies[i]["mitm_held"]; says && !far && now.TabMark(*p) != "" {
				continue // in version 2.1 there is nothing to send
			}
			p.MITMHeld = w.MITMHeld && (!content || len(p.MITM)+len(p.MITMLists) > 0 || p.MITMAuto) || content && p.MITMHeld
		}
	}
}
