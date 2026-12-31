package keep

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/inspect"
)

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

// API is what the calls need from the program. Everything else that may call it
// (a browser, another computer) is for the program to keep away.
type API struct {
	// With calls f with the extensions as they are now.
	With func(f func(*Keeper))
	// Record is a record of the program's activity, as the app sent it back, as
	// an extension gets to know the connection.
	Record func(record json.RawMessage) (extension.Connection, error)
	// Event is a request whose contents are kept.
	Event func(id uint64) (inspect.Event, bool)
}

// Routes adds the calls to mux:
//
//	GET    PREFIX                -> [View]
//	GET    PREFIX/{name}/lines   -> {"code","lines"} the code as a person reads it who
//	                             is asked to allow it, with what changed since "before"
//	                             "watch": it only watches;
//	                             "wishes" is what it asks for, "knows" and "say" what it
//	                             could know then and so send to the network
//	POST   PREFIX/{name}/allow   {"code","open","told","watch"} the code the person saw and
//	                             allows; 409 when it is another by now. open are the
//	                             "door"s of the wishes they allow, all others are closed;
//	                             told is "knows" as they saw it. "watch": it runs, but only
//	                             its log says what it would have done
//	DELETE PREFIX/{name}/allow   it runs no more
//	GET    PREFIX/{name}/log     -> [{"time","text","problem","would"}]: would is what
//	                             one that watches would have done
//	DELETE PREFIX/{name}/log     forgets it
//	GET    PREFIX/{name}/storage -> [StorageView]
//	DELETE PREFIX/{name}/storage?area=  empties one of them
//	POST   PREFIX/cloud          {"doc"} the storages in iCloud, "" for none yet
//	                             -> Met: them and those here together
//	POST   PREFIX/check          {"code"} -> Trial, with "info" or "error"
//	POST   PREFIX/try            {"code"} and what to try it with -> Trial:
//	                             "record": one of the program's activity, with its "time";
//	                             "function":"request" or "answer" and "live": the id of a request
//	                             whose contents are kept; or, typed by hand,
//	                             "connection", or "function","message","body"
//	POST   PREFIX/test          {"code","tests"} runs tests of the code, a script of their
//	                             own (extension.Host.Test) -> extension.Tested
//
// The calls that change something answer with the list. The last three run code
// that is not saved and may not run yet, for the person who writes it: what it
// answers has no effect.
//
// wrap goes around each call (nil: nothing).
func Routes(mux *http.ServeMux, prefix string, wrap func(http.HandlerFunc) http.HandlerFunc, d API) {
	route := func(pattern string, f func(w http.ResponseWriter, r *http.Request, x *Keeper)) {
		method, path, _ := strings.Cut(pattern, " ")
		h := func(w http.ResponseWriter, r *http.Request) { d.With(func(x *Keeper) { f(w, r, x) }) }
		if wrap != nil {
			h = wrap(h)
		}
		mux.HandleFunc(method+" "+prefix+path, h)
	}
	read := func(w http.ResponseWriter, r *http.Request, to any) bool {
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, trialMax)).Decode(to)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
		}
		return err == nil
	}
	allow := func(w http.ResponseWriter, x *Keeper, name string, code *string, g Grant) {
		switch err := x.AllowWith(name, code, g); {
		case errors.Is(err, errNoExtension):
			fail(w, http.StatusNotFound, err.Error())
		case errors.Is(err, errDoor):
			fail(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, errOtherExtension):
			fail(w, http.StatusConflict, err.Error())
		case errors.Is(err, errTaken):
			fail(w, http.StatusServiceUnavailable, err.Error())
		case err != nil:
			fail(w, http.StatusInternalServerError, err.Error())
		default:
			writeJSON(w, x.Views())
		}
	}
	route("GET ", func(w http.ResponseWriter, r *http.Request, x *Keeper) { writeJSON(w, x.Views()) })
	route("GET /{name}/lines", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
		v, err := x.Lines(r.PathValue("name"))
		if err != nil {
			fail(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, v)
	})
	route("POST /{name}/allow", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
		var q struct {
			Code *string
			Grant
		}
		if !read(w, r, &q) {
			return
		}
		if q.Code == nil {
			fail(w, http.StatusBadRequest, "say which code may run")
			return
		}
		allow(w, x, r.PathValue("name"), q.Code, q.Grant)
	})
	route("DELETE /{name}/allow", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
		allow(w, x, r.PathValue("name"), nil, Grant{})
	})
	route("GET /{name}/log", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
		writeJSON(w, x.Host.Log(r.PathValue("name")))
	})
	route("DELETE /{name}/log", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
		x.Host.ClearLog(r.PathValue("name"))
		writeJSON(w, x.Views())
	})
	route("GET /{name}/storage", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
		v, err := x.Storage(r.PathValue("name"))
		if err != nil {
			fail(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, v)
	})
	route("DELETE /{name}/storage", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
		switch err := x.Empty(r.PathValue("name"), r.URL.Query().Get("area")); {
		case errors.Is(err, errTaken), errors.Is(err, errUnread):
			fail(w, http.StatusServiceUnavailable, err.Error())
		case err != nil:
			fail(w, http.StatusNotFound, err.Error())
		default:
			v, _ := x.Storage(r.PathValue("name"))
			writeJSON(w, v)
		}
	})
	route("POST /cloud", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
		var q struct{ Doc string }
		if !read(w, r, &q) {
			return
		}
		switch m, err := x.Meet(q.Doc); {
		case errors.Is(err, errTaken), errors.Is(err, errUnread):
			fail(w, http.StatusServiceUnavailable, err.Error())
		case err != nil:
			fail(w, http.StatusBadRequest, err.Error())
		default:
			writeJSON(w, m)
		}
	})
	route("POST /check", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
		var q struct{ Code string }
		if read(w, r, &q) {
			x.Warm()
			t := x.Host.Check(q.Code)
			writeJSON(w, trialOf(t, func(o *Trial) { o.Info = &t.Info }))
		}
	})
	route("POST /test", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
		var q struct{ Code, Tests string }
		if read(w, r, &q) {
			x.Warm()
			writeJSON(w, x.Host.Test(q.Code, q.Tests))
		}
	})
	route("POST /try", func(w http.ResponseWriter, r *http.Request, x *Keeper) {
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
	Record     json.RawMessage
	Connection *extension.Connection
	Function   string
	Live       uint64
	Message    *extension.Message
	Body       *string // of the message
}

func (q *trialQuestion) try(d API, x *Keeper) (Trial, error) {
	c, m, state, edited := q.Connection, q.Message, "", false
	at := x.Host.Here(time.Now())
	switch {
	case len(q.Record) > 0 && string(q.Record) != "null":
		var when struct{ Time time.Time }
		if err := json.Unmarshal(q.Record, &when); err != nil {
			return Trial{}, err
		}
		known, err := d.Record(q.Record)
		if err != nil {
			return Trial{}, err
		}
		if !when.Time.IsZero() {
			at = x.Host.Here(when.Time)
		}
		c = &known
	case c == nil && q.Function != extension.OnRequest && q.Function != extension.OnAnswer:
		return Trial{}, errors.New("say what to try it with")
	case c == nil && q.Live != 0:
		e, ok := d.Event(q.Live)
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
		if most, _ := x.Host.Bodies(); len(*m.Body) > most {
			m.Body, state = nil, "long"
		}
	}
	x.Warm()
	if c != nil {
		c.At(at)
		t := x.Host.TryConnection(q.Code, *c)
		out := trialOf(t, func(o *Trial) { o.Verdict = &t.Connection })
		out.Lines = extension.ConnectionLines(*c)
		return out, nil
	}
	*m = extension.Clean(*m)
	t := x.Host.TryMessage(q.Code, q.Function, *m)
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

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false) // & as six bytes, in long code
	enc.Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
