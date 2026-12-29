package synchome

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

// The API for the devices that sync:
//
//	GET    /v1/sync       -> {"tag","line","at","by","size","link","link_name",
//	                      "server_pin","wireguard_key","key_from","doc"}
//	GET    /v1/sync?after=TAG&wait=SECONDS  the same once there is another
//	                      version, or without "doc" when the time is up
//	PUT    /v1/sync       {"over":TAG,"doc":{..},"as":As} -> {"tag","line",..}
//	PUT    /v1/sync/link  {"over":NAME} names this device as the link to iCloud
//	                      -> as GET, without "doc"
//	DELETE /v1/sync/link  it is not any more -> the same
//	POST   /v1/sync/key/give  waits to hand over the key to another device
//	POST   /v1/sync/key/take  is joined with the one that waits
//
// Without a document "tag" is "". "doc" is what the devices sealed.
// A device saves "line" with what it remembers of the last round, and forgets
// all that where it finds another one (Info.Line), or it deletes what others
// still have. "link" says who joined with iCloud last (AsLink), or was named
// since: "" (no device), "you" or "other", with its name here in "link_name". A
// device that takes its place by a call says that name in "over", so that the
// person was asked about that one.
//
// "server_pin" and "wireguard_key" are of the servers that run here (Tunnels).
//
// "key_from" is the name of another device that waits to hand over its key. The
// connections of the last two calls go over to "snake-sync-key": what the two
// devices say on them is passed on as it is (Client.GiveKey, Client.TakeKey).
//
// A refusal has "error" and, with status 409, "code": "changed" (another device
// was faster: read again, merge, write again), "link" (another device is the
// link: ask the person), "nobody" (no device waits to hand over the key) or
// "busy" (another one does already).

// longestWait is how long a request waits for a change at most: less than the
// ReadTimeout of control.Server, which ends the request's context.
const longestWait = 25 * time.Second

// logEvery is how many seconds are at least between two problems in the log.
const logEvery = 60

// What Answer.Link can be.
const (
	LinkNone  = ""
	LinkYou   = "you"
	LinkOther = "other"
)

// Answer is what a device hears of the document.
type Answer struct {
	Info
	Link     string `json:"link"`
	LinkName string `json:"link_name,omitempty"`
	Tunnels
	// KeyFrom is another device that waits to hand over the key (handover).
	KeyFrom string `json:"key_from,omitempty"`
	// Doc is nil where there is none, or no other one.
	Doc json.RawMessage `json:"doc,omitempty"`
}

// Tunnels are how a device knows which of its tunnels lead to the home device:
// away from home it asks it through one of them, at the same address.
type Tunnels struct {
	// ServerPin is the key of the Snakey server, as a tunnel has it.
	ServerPin string `json:"server_pin,omitempty"`
	// WireGuardKey is the public key of the WireGuard server.
	WireGuardKey string `json:"wireguard_key,omitempty"`
}

// Options of Routes.
type Options struct {
	// Caller is the device that asks; false: it may not.
	Caller func(context.Context) (Device, bool)
	// Name is what the device with this pin is called, "" if it does not sync
	// here any more.
	Name func(pin string) string
	// Tunnels is about the servers that run here now (nil: none).
	Tunnels func() Tunnels
	// Logf gets what went wrong here; the devices only hear that it did.
	Logf func(string, ...any)
}

var (
	// ErrNotHere: the device is not (any more) one that may sync here.
	ErrNotHere = errors.New("this device does not sync here")
	errTrouble = errors.New("the home device could not read or save what is synced")
)

// Routes adds the calls of the devices.
func (s *Store) Routes(mux *http.ServeMux, o Options) {
	handle := func(pattern string, h func(w http.ResponseWriter, r *http.Request, by Device)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			by, ok := o.Caller(r.Context())
			if !ok || by.Pin == "" {
				fail(w, http.StatusForbidden, "", ErrNotHere)
				return
			}
			h(w, r, by)
		})
	}
	keys := &handover{known: func(d Device) bool { return o.Name(d.Pin) != "" }}
	var logged atomic.Int64 // when: the devices ask again and again
	refuse := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, ErrChanged):
			fail(w, http.StatusConflict, "changed", err)
		case errors.Is(err, ErrLinked):
			fail(w, http.StatusConflict, "link", err)
		case errors.Is(err, ErrNobody):
			fail(w, http.StatusConflict, "nobody", err)
		case errors.Is(err, ErrBusy):
			fail(w, http.StatusConflict, "busy", err)
		case errors.Is(err, ErrTooLarge):
			fail(w, http.StatusRequestEntityTooLarge, "", err)
		case errors.Is(err, ErrNotSealed):
			fail(w, http.StatusBadRequest, "", err)
		default:
			now, last := time.Now().Unix(), logged.Load()
			since := now - last // below 0: the clock was put right
			if o.Logf != nil && (since < 0 || since >= logEvery) && logged.CompareAndSwap(last, now) {
				o.Logf("sync: %v", err)
			}
			fail(w, http.StatusInternalServerError, "", errTrouble)
		}
	}
	// linkOf is the link as the device by hears of it. One that does not sync
	// here any more is none.
	linkOf := func(by Device) (pin, link, name string, err error) {
		pin, err = s.Link()
		switch {
		case err != nil || pin == "":
		case pin == by.Pin:
			link = LinkYou
		default:
			if name = o.Name(pin); name != "" {
				link = LinkOther
			}
		}
		return pin, link, name, err
	}
	send := func(w http.ResponseWriter, by Device, v Version) {
		_, link, name, err := linkOf(by)
		if err != nil {
			refuse(w, err)
			return
		}
		a := Answer{Info: v.Info, Link: link, LinkName: name, KeyFrom: keys.from(by)}
		if o.Tunnels != nil {
			a.Tunnels = o.Tunnels()
		}
		b, err := json.Marshal(a)
		if err != nil {
			refuse(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if v.Doc != nil { // as it is, without a copy in memory
			w.Write(append(b[:len(b)-1], `,"doc":`...))
			w.Write(v.Doc)
			b = []byte("}")
		}
		w.Write(b)
	}
	// about sends what is there now without the document.
	about := func(w http.ResponseWriter, by Device) {
		info, err := s.Info()
		if err != nil {
			refuse(w, err)
			return
		}
		send(w, by, Version{Info: info})
	}
	handle("GET /v1/sync", func(w http.ResponseWriter, r *http.Request, by Device) {
		if q := r.URL.Query(); q.Has("after") {
			seconds, _ := strconv.Atoi(q.Get("wait")) // too large a number is the largest
			most := int(longestWait / time.Second)
			ctx, stop := context.WithTimeout(r.Context(), time.Duration(min(max(seconds, 0), most))*time.Second)
			now, err := s.Wait(ctx, q.Get("after"))
			stop()
			if err != nil {
				refuse(w, err)
				return
			}
			// It may have been removed while it waited.
			if o.Name(by.Pin) == "" {
				fail(w, http.StatusForbidden, "", ErrNotHere)
				return
			}
			if now.Tag == q.Get("after") {
				send(w, by, Version{Info: now})
				return
			}
		}
		v, err := s.Get()
		if err != nil {
			refuse(w, err)
			return
		}
		send(w, by, v)
	})
	handle("PUT /v1/sync", func(w http.ResponseWriter, r *http.Request, by Device) {
		var q struct {
			Over string          `json:"over"`
			Doc  json.RawMessage `json:"doc"`
			As   As              `json:"as"`
		}
		if !readJSON(w, r, int64(s.most)+1<<10, &q) {
			return
		}
		info, err := s.Put(q.Over, q.Doc, by, q.As)
		if err != nil {
			refuse(w, err)
			return
		}
		writeJSON(w, http.StatusOK, info)
	})
	handle("PUT /v1/sync/link", func(w http.ResponseWriter, r *http.Request, by Device) {
		var q struct {
			Over string `json:"over"`
		}
		if !readJSON(w, r, 1<<12, &q) {
			return
		}
		pin, link, name, err := linkOf(by)
		if err == nil && link == LinkOther && q.Over != name {
			err = ErrLinked
		}
		if err == nil {
			err = s.SetLink(by.Pin, pin)
		}
		if err != nil {
			refuse(w, err)
			return
		}
		about(w, by)
	})
	handle("DELETE /v1/sync/link", func(w http.ResponseWriter, r *http.Request, by Device) {
		// ErrLinked: it is not the link, as asked.
		if err := s.SetLink("", by.Pin); err != nil && !errors.Is(err, ErrLinked) {
			refuse(w, err)
			return
		}
		about(w, by)
	})
	handle("POST /v1/sync/key/give", func(w http.ResponseWriter, r *http.Request, by Device) {
		keys.give(w, r, by, refuse)
	})
	handle("POST /v1/sync/key/take", func(w http.ResponseWriter, _ *http.Request, by Device) {
		keys.take(w, by, refuse)
	})
}

func fail(w http.ResponseWriter, status int, code string, err error) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code,omitempty"`
	}{err.Error(), code})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
}

// readJSON reads a request of up to most bytes; false: it has answered.
func readJSON(w http.ResponseWriter, r *http.Request, most int64, to any) bool {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, most)).Decode(to)
	var large *http.MaxBytesError
	switch {
	case errors.As(err, &large):
		fail(w, http.StatusRequestEntityTooLarge, "", ErrTooLarge)
	case err != nil:
		fail(w, http.StatusBadRequest, "", err)
	}
	return err == nil
}
