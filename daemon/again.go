package daemon

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/export"
	"github.com/irisariuan/snake-core/shared/inspect"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
)

// Requests in intercepted connections, for the person to pause, edit, send
// again and take along. For the apps here only, as all of /v1/mitm/live is:
//
//	PUT  /v1/mitm/hold      {"sites":["example.com"]} has requests to them
//	                        wait -> inspect.Live; none: nothing waits.
//	                        "what":"answers" has the answers wait instead,
//	                        "both" both.
//	                        Contents have to be kept (PUT /v1/mitm/live)
//	POST /v1/mitm/live/{id}/go  inspect.Answer: lets a waiting request go,
//	                        {} as it is, {"stop":true} not at all, or
//	                        {"draft":…} as edited -> inspect.Live
//	GET  /v1/mitm/live/{id}/request  the request, to be edited -> inspect.Draft
//	GET  /v1/mitm/live/{id}/answer  a waiting answer, to be edited
//	                        -> inspect.Reply
//	POST /v1/mitm/live/{id}/answer  inspect.ReplyAnswer: lets it go, {} as it
//	                        is, {"stop":true} not at all, or {"answer":…} as
//	                        edited -> inspect.Live
//	POST /v1/mitm/send      inspect.Draft -> {"id"}, its event. It goes the
//	                        way of the app that made the request
//	GET  /v1/mitm/live/{id}/curl  a command for the person's clipboard
//	                        -> {"text","loses"}; ?shell=cmd for Windows'
//	                        command prompt. loses: it cannot say it all
//	GET  /v1/mitm/har       the events as a HAR file; ?id=1,2 only those,
//	                        ?logins=1 with cookies and login headers
//
// Exports hold passwords: they are in no log, and the apps say so.

// draftMax bounds a sent draft: its body can be typed or pasted.
const (
	draftMax      = 8 << 20
	phoneDraftMax = 1 << 20
)

func (d *Daemon) mitmWay() mitm.Way  { return d.eng }
func (o *Offline) mitmWay() mitm.Way { return nil }

// draft is Hub.Draft once the body has arrived in its file.
func draft(d mitmAPI, id uint64) (inspect.Draft, error) {
	h := &d.mitmProxy().Hub
	h.Flush(2 * time.Second)
	return h.Draft(id)
}

func againRoutes(mux *http.ServeMux, d mitmAPI) {
	bad := func(w http.ResponseWriter, err error) {
		code := http.StatusBadRequest
		if err == inspect.ErrGone {
			code = http.StatusNotFound
		}
		fail(w, code, err.Error())
	}
	most := int64(draftMax)
	if onPhone() {
		most = phoneDraftMax
	}
	id := func(r *http.Request) uint64 {
		n, _ := strconv.ParseUint(r.PathValue("id"), 10, 64)
		return n
	}
	mux.HandleFunc("PUT /v1/mitm/hold", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Sites []string
			What  string
		}
		if !readUpTo(w, r, 1<<16, &q) {
			return
		}
		h := &d.mitmProxy().Hub
		if err := h.Hold(q.Sites, q.What); err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, look(h, r, 0))
	})
	mux.HandleFunc("POST /v1/mitm/live/{id}/go", func(w http.ResponseWriter, r *http.Request) {
		var a inspect.Answer
		if !readUpTo(w, r, most, &a) {
			return
		}
		h := &d.mitmProxy().Hub
		if err := h.LetGo(id(r), a); err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, look(h, r, 0))
	})
	mux.HandleFunc("GET /v1/mitm/live/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		a, err := d.mitmProxy().Hub.Reply(id(r))
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, a)
	})
	mux.HandleFunc("POST /v1/mitm/live/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		var a inspect.ReplyAnswer
		if !readUpTo(w, r, most, &a) {
			return
		}
		h := &d.mitmProxy().Hub
		if err := h.LetReplyGo(id(r), a); err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, look(h, r, 0))
	})
	mux.HandleFunc("GET /v1/mitm/live/{id}/request", func(w http.ResponseWriter, r *http.Request) {
		dr, err := draft(d, id(r))
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, dr)
	})
	mux.HandleFunc("POST /v1/mitm/send", func(w http.ResponseWriter, r *http.Request) {
		var dr inspect.Draft
		if !readUpTo(w, r, most, &dr) {
			return
		}
		way := d.mitmWay()
		if way == nil {
			fail(w, http.StatusConflict, "switch Snake on first: requests go the way your policies say")
			return
		}
		n, err := d.mitmProxy().Send(dr, way, nil)
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, struct {
			ID uint64 `json:"id"`
		}{n})
	})
	mux.HandleFunc("GET /v1/mitm/live/{id}/curl", func(w http.ResponseWriter, r *http.Request) {
		dr, err := draft(d, id(r))
		if err != nil {
			bad(w, err)
			return
		}
		cmd := r.URL.Query().Get("shell") == "cmd"
		writeJSON(w, struct {
			Text  string `json:"text"`
			Loses bool   `json:"loses,omitempty"`
		}{export.Curl(dr, cmd), dr.BodyState != "" || export.CurlLoses(dr, cmd)})
	})
	mux.HandleFunc("GET /v1/mitm/har", func(w http.ResponseWriter, r *http.Request) {
		var ids []uint64
		if s := r.URL.Query().Get("id"); s != "" {
			for _, p := range strings.Split(s, ",") {
				n, err := strconv.ParseUint(p, 10, 64)
				if err != nil {
					fail(w, http.StatusBadRequest, "id must be numbers of events")
					return
				}
				ids = append(ids, n)
			}
		}
		h := &d.mitmProxy().Hub
		h.Flush(2 * time.Second)
		if ids = h.Has(ids); len(ids) == 0 {
			bad(w, inspect.ErrGone)
			return
		}
		// One at a time: together they take a lot of memory.
		evs := func(yield func(*inspect.Event) bool) {
			for _, id := range ids {
				e, ok := h.Event(id)
				if len(ids) > 1 && onPhone() { // the memory of a phone's VPN
					e.ReqImage, e.RespImage = nil, nil
				}
				if ok && !yield(&e) {
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = export.HAR(w, evs, Version, r.URL.Query().Get("logins") != "") // the app went away
	})
}
