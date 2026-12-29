package synchome

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"
)

// The API for the devices that sync:
//
//	GET    /v1/sync                 -> {"tag","at","by","size","doc","link"}
//	GET    /v1/sync?after=TAG&wait=SECONDS  the same once there is another
//	                                version, or without "doc" when the time is up
//	PUT    /v1/sync  {"over":TAG,"doc":{..},"link":bool} -> {"tag",..}
//	PUT    /v1/sync/link  {"over":LINK} this device is the link to iCloud now
//	DELETE /v1/sync/link            it is not any more
//
// Without a document "tag" is "". 409 answers a device that was too late, with
// what is there now; it has "error" and, for the document, "tag". "link" says
// who the link is: "" (no device), "you" or "other". The one that takes its
// place says what it was told, so that the person was asked about that one.

// longestWait is how long a request waits for a change at most: less than the
// ReadTimeout of control.Server, which ends the request's context.
const longestWait = 25 * time.Second

const (
	linkNone  = ""
	linkYou   = "you"
	linkOther = "other"
)

type answer struct {
	Version
	Link string `json:"link"`
	// LinkName is what the link is called here, if it is another device.
	LinkName string `json:"link_name,omitempty"`
}

// Options of Routes.
type Options struct {
	// Caller is the device that asks; false: it may not.
	Caller func(context.Context) (Device, bool)
	// Name is what the device with this pin is called, "" if it does not sync
	// here any more.
	Name func(pin string) string
}

// Routes adds the calls of the devices.
func (s *Store) Routes(mux *http.ServeMux, o Options) {
	handle := func(pattern string, h func(w http.ResponseWriter, r *http.Request, by Device)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			by, ok := o.Caller(r.Context())
			if !ok || by.Pin == "" {
				fail(w, http.StatusForbidden, errors.New("this is for devices that sync here"), "")
				return
			}
			h(w, r, by)
		})
	}
	// linkOf is the link as the device by hears of it. One that does not sync
	// here any more is none.
	linkOf := func(by Device) (pin, link, name string, err error) {
		pin, err = s.Link()
		switch {
		case err != nil || pin == "":
		case pin == by.Pin:
			link = linkYou
		default:
			if name = o.Name(pin); name != "" {
				link = linkOther
			}
		}
		return pin, link, name, err
	}
	send := func(w http.ResponseWriter, by Device, v Version) {
		_, link, name, err := linkOf(by)
		if err != nil {
			fail(w, http.StatusInternalServerError, err, "")
			return
		}
		writeJSON(w, http.StatusOK, answer{Version: v, Link: link, LinkName: name})
	}
	handle("GET /v1/sync", func(w http.ResponseWriter, r *http.Request, by Device) {
		q := r.URL.Query()
		if q.Has("after") {
			seconds, _ := strconv.Atoi(q.Get("wait"))
			ctx, stop := context.WithTimeout(r.Context(), min(max(time.Duration(seconds), 0)*time.Second, longestWait))
			now, err := s.Wait(ctx, q.Get("after"))
			stop()
			if err != nil {
				fail(w, http.StatusInternalServerError, err, "")
				return
			}
			if now.Tag == q.Get("after") {
				send(w, by, Version{Info: now})
				return
			}
			// It may have been removed while it waited.
			if name := o.Name(by.Pin); name == "" {
				fail(w, http.StatusForbidden, errors.New("this device does not sync here any more"), "")
				return
			}
		}
		v, err := s.Get()
		if err != nil {
			fail(w, http.StatusInternalServerError, err, "")
			return
		}
		send(w, by, v)
	})
	handle("PUT /v1/sync", func(w http.ResponseWriter, r *http.Request, by Device) {
		var q struct {
			Over string          `json:"over"`
			Doc  json.RawMessage `json:"doc"`
			Link bool            `json:"link"`
		}
		if !readJSON(w, r, MaxData+1<<10, &q) {
			return
		}
		switch info, err := s.Put(q.Over, q.Doc, by, q.Link); {
		case errors.Is(err, ErrChanged), errors.Is(err, ErrLinked):
			fail(w, http.StatusConflict, err, info.Tag)
		case errors.Is(err, ErrTooLarge):
			fail(w, http.StatusRequestEntityTooLarge, err, "")
		case errors.Is(err, ErrNotSealed):
			fail(w, http.StatusBadRequest, err, "")
		case err != nil:
			fail(w, http.StatusInternalServerError, err, "")
		default:
			writeJSON(w, http.StatusOK, info)
		}
	})
	setLink := func(w http.ResponseWriter, by Device, pin, was string) {
		switch err := s.SetLink(pin, was); {
		case errors.Is(err, ErrLinked):
			fail(w, http.StatusConflict, err, "")
		case err != nil:
			fail(w, http.StatusInternalServerError, err, "")
		default:
			info, _ := s.Info()
			send(w, by, Version{Info: info})
		}
	}
	handle("PUT /v1/sync/link", func(w http.ResponseWriter, r *http.Request, by Device) {
		// Over is the name of the link that the person agreed to replace.
		var q struct {
			Over string `json:"over"`
		}
		if !readJSON(w, r, 1<<12, &q) {
			return
		}
		pin, link, name, err := linkOf(by)
		if err != nil {
			fail(w, http.StatusInternalServerError, err, "")
			return
		}
		if link == linkOther && q.Over != name {
			fail(w, http.StatusConflict, ErrLinked, "")
			return
		}
		setLink(w, by, by.Pin, pin)
	})
	handle("DELETE /v1/sync/link", func(w http.ResponseWriter, r *http.Request, by Device) {
		pin, _, _, err := linkOf(by)
		if err != nil {
			fail(w, http.StatusInternalServerError, err, "")
			return
		}
		if pin != by.Pin { // it is not, already
			info, _ := s.Info()
			send(w, by, Version{Info: info})
			return
		}
		setLink(w, by, "", pin)
	})
}

func fail(w http.ResponseWriter, code int, err error, tag string) {
	writeJSON(w, code, struct {
		Error string `json:"error"`
		Tag   string `json:"tag,omitempty"`
	}{err.Error(), tag})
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
		fail(w, http.StatusRequestEntityTooLarge, ErrTooLarge, "")
	case err != nil:
		fail(w, http.StatusBadRequest, err, "")
	}
	return err == nil
}
