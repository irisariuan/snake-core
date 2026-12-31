package extension

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snake-hiss/match"
)

// What extensions get from the network. A script asks and goes on; what
// arrives is told to a function of it later.

// call is a request as a script wants it.
type call struct {
	URL     string              `json:"url"`
	Method  string              `json:"method"`
	Headers map[string][]string `json:"headers"`
	// Note comes back with the answer, so that the script knows which it is.
	Note string  `json:"note"`
	Body *string `json:"-"`
}

// Order is what a Carrier brings.
type Order struct {
	Name    string // of the extension
	URL     string
	Method  string
	Headers map[string][]string
	Body    *string
	// Allowed says whether a site may be asked, also one that the first
	// leads to.
	Allowed func(site string) bool
	Most    int // bytes of the answer
}

// Arrival is what came. Body is nil with an error.
type Arrival struct {
	URL     string
	Status  int
	Headers map[string][]string
	Body    *string
}

// Carrier asks sites for extensions (package reach).
type Carrier func(ctx context.Context, o Order) (Arrival, error)

const (
	// callsMinute and callsAtOnce are the most requests of an extension.
	callsMinute = 30
	callsAtOnce = 4
	// callHeaders, noteLength and addressLong are the most bytes of the
	// headers, the note and the address of a request: a call can make several,
	// and all have to fit in the head of a frame, where JSON can make six
	// bytes of one.
	callHeaders = 16 << 10
	noteLength  = 1 << 10
	addressLong = 8 << 10
	// soon is how long after a download that failed the next try is, at
	// first; each time twice as long.
	soon = 5 * time.Minute
	// look is how often the time is looked at at least: a timer of Go stands
	// still while the device sleeps, and does not see that its clock is set.
	look = 5 * time.Minute
)

// wall is now by the clock on the wall, which goes on while the device sleeps.
func (h *Host) wall() time.Time { return h.now().Round(0) }

// read checks a request that a script wants, in the script's place and again
// in the Host.
func (c *call) check(sites *match.Set) error {
	if len(c.URL) > addressLong {
		return fmt.Errorf("an address has %d KB at most", addressLong>>10)
	}
	if len(c.Note) > noteLength {
		return fmt.Errorf("a note has %d KB at most", noteLength>>10)
	}
	u, err := Address(c.URL)
	if err != nil {
		return err
	}
	if !Reaches(sites, u.Hostname()) {
		return fmt.Errorf("the code does not ask for this site at its top: // @network %s", u.Hostname())
	}
	if c.URL = u.String(); len(c.URL) > addressLong { // it can be longer now
		return fmt.Errorf("an address has %d KB at most", addressLong>>10)
	}
	switch c.Method = strings.ToUpper(c.Method); c.Method {
	case "":
		c.Method = http.MethodGet
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
	default:
		return errors.New("the method is not allowed")
	}
	if c.Body != nil && (c.Method == http.MethodGet || c.Method == http.MethodHead) {
		return errors.New("a request with this method has no body")
	}
	size := 0
	for name, values := range c.Headers {
		if !token(name) || fixed[strings.ToLower(name)] {
			return errors.New("this header cannot be sent: " + short(name))
		}
		if len(values) == 0 {
			return errors.New("a header has no value: " + short(name))
		}
		for _, v := range values {
			size += len(name) + len(v)
			if strings.ContainsFunc(v, func(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f }) {
				return errors.New("a header has a line break or another sign that is not allowed: " + short(name))
			}
		}
	}
	if size > callHeaders {
		return errors.New("the headers are too long")
	}
	return nil
}

// Carry sets who asks sites, and begins with the downloads; nil: nobody does.
func (h *Host) Carry(c Carrier) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.carrier = c
	h.plan()
}

// opened reports whether the network is open to k as things are: not if it
// knows, or could come to know, more than the person was told when they opened
// it. h.mu is held.
func (k *known) opened() bool {
	for _, all := range []Marks{k.knows, k.could} {
		for m := range all {
			if !slices.Contains(k.Told, m) {
				return false
			}
		}
	}
	return true
}

// fetch has a request of k carried. h.mu is held.
func (h *Host) fetch(k *known, c call) {
	if len(k.access.Sites) == 0 || c.check(k.sites) != nil || c.Body != nil && !legal(*c.Body) || !legal(c.Note) {
		return // only a process that was taken over gets here
	}
	h.minute(k)
	// Each counts, also one that is refused: a script that asks again when it
	// hears of that would never end.
	if k.calls++; k.calls > callsMinute {
		k.lose(h.now(), fmt.Sprintf("it made more than %d requests in a minute: the others are lost", callsMinute))
		return
	}
	if k.Watch {
		k.would(h, "ask "+c.Method+" "+c.URL)
		return
	}
	answer := func(a Arrival, err error) { h.arrived(k, c.Note, a, err) }
	a := Arrival{URL: c.URL}
	switch {
	case !k.opened():
		k.lose(h.now(), "its network is closed: it could know more by now than you were told. Allow it again to open it")
		answer(a, errors.New("the network is closed until the extension is allowed again"))
		return
	case h.carrier == nil:
		answer(a, errors.New("nothing is routed at the moment"))
		return
	case k.flying >= callsAtOnce:
		answer(a, fmt.Errorf("%d requests are on their way already", callsAtOnce))
		return
	}
	k.flying++
	id, ctx, carry := k.id, k.life, h.carrier
	sites := k.sites
	o := Order{Name: k.Name, URL: c.URL, Method: c.Method, Headers: c.Headers, Body: c.Body, Most: h.limits.Body,
		Allowed: func(site string) bool { return Reaches(sites, site) }}
	go func() {
		got, err := carry(ctx, o)
		h.mu.Lock()
		defer h.mu.Unlock()
		k.flying--
		if k.id != id {
			return // closed or changed meanwhile
		}
		if got.URL == "" {
			got.URL = c.URL
		}
		h.arrived(k, c.Note, got, err)
	}()
}

// arrived tells k what became of a request. h.mu is held.
func (h *Host) arrived(k *known, note string, a Arrival, err error) {
	why := ""
	if err != nil {
		why, a.Body = short(strings.ToValidUTF8(err.Error(), "\uFFFD")), nil
	}
	h.post(k, arrivedQuestion(note, a, why), nil)
}

// arrivedQuestion tells an extension what came for a request of it, or why
// nothing did.
func arrivedQuestion(note string, a Arrival, why string) question {
	head := struct {
		URL     string              `json:"url"`
		Status  int                 `json:"status"`
		Headers map[string][]string `json:"headers"`
		Note    string              `json:"note"`
		Error   string              `json:"error,omitempty"`
	}{a.URL, a.Status, a.Headers, note, why}
	if head.Headers == nil {
		head.Headers = map[string][]string{}
	}
	b := encode(head)
	if len(b) > headLimit/2 {
		head.Headers = map[string][]string{} // it would not take them at all
		b = encode(head)
	}
	return question{Function: OnArrived, Head: b, Body: a.Body}
}

// downloadedQuestion tells an extension what a download of it brought.
func downloadedQuestion(w Wish, body *string) question {
	return question{Function: OnDownloaded, Body: body, Head: encode(struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}{w.Name, w.URL})}
}

// timerQuestion tells an extension that a timer of it is due.
func timerQuestion(name string, hour, minute, weekday int) question {
	return question{Function: OnTimer, Head: encode(struct {
		Name    string `json:"name"`
		Hour    int    `json:"hour"`
		Minute  int    `json:"minute"`
		Weekday int    `json:"weekday"`
	}{name, hour, minute, weekday})}
}

// download is a download or a timer of an extension and how it goes.
type download struct {
	Wish
	next   time.Time
	wait   time.Duration // before the next try after a failure
	flying bool
}

// due sets when it is to come next, by when it came last (zero: never).
func (d *download) due(last, now time.Time) {
	d.next = time.Time{}
	if !last.IsZero() && !last.After(now) {
		d.next = last.Add(time.Duration(d.Every) * time.Minute)
	}
}

// fetchedKey is what the time of a download is kept by.
func fetchedKey(name string, w Wish) string { return match.ExtensionKey(name) + " " + w.Door }

// plan sets the clock for the next download or timer. h.mu is held. The clock
// does not wake a device that sleeps: what was due comes soon after it is awake.
func (h *Host) plan() {
	if h.clock != nil {
		h.clock.Stop()
		h.clock = nil
	}
	if h.carrier == nil {
		return
	}
	var next time.Time
	any := false
	for _, k := range h.have {
		if k.id == 0 {
			continue
		}
		for _, d := range k.loads {
			if every := time.Duration(d.Every) * time.Minute; d.next.Sub(h.wall()) > every {
				d.next = h.wall().Add(every) // the clock was set back
			}
			if !d.flying && (!any || d.next.Before(next)) {
				next, any = d.next, true
			}
		}
	}
	if any {
		h.clock = time.AfterFunc(min(max(next.Sub(h.wall()), 0), look), h.download)
	}
}

// download begins all downloads and timers that are due.
func (h *Host) download() {
	h.mu.Lock()
	defer h.mu.Unlock()
	defer h.plan()
	if h.carrier == nil {
		return
	}
	now := h.wall()
	clock := now
	if h.zone.Load() != nil {
		clock = h.Here(now)
	}
	for _, k := range h.have {
		if k.id == 0 {
			continue
		}
		for _, d := range k.loads {
			if !d.flying && !d.next.After(now) {
				d.flying = true
				if d.Kind == WishTimer {
					h.post(k, timerQuestion(d.Name, clock.Hour(), clock.Minute(), int(clock.Weekday())), h.done(k, k.id, d))
					continue
				}
				go h.bring(k, k.id, d, h.carrier, k.life, k.Name)
			}
		}
	}
}

func (h *Host) bring(k *known, id uint64, d *download, carry Carrier, life context.Context, name string) {
	a, err := carry(life, Order{Name: name, URL: d.URL, Method: http.MethodGet, Most: h.limits.Body,
		// Only the site that the person was shown.
		Allowed: func(site string) bool { return site == d.Host }})
	if err == nil && a.Status != http.StatusOK {
		err = fmt.Errorf("the site answered with status %d", a.Status)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if k.id != id {
		return
	}
	if err != nil {
		k.write(Line{Time: h.now(), Text: short("the download " + d.Name + " failed: " + strings.ToValidUTF8(err.Error(), "\uFFFD")), Problem: true})
		h.again(d)
		return
	}
	h.post(k, downloadedQuestion(d.Wish, a.Body), h.done(k, id, d))
}

// done gives what to call, without h.mu, once k was told of d.
func (h *Host) done(k *known, id uint64, d *download) func(error) {
	return func(told error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if k.id != id {
			return
		}
		if kind := KindOf(told); kind == Busy || kind == Paused || kind == Stopped {
			h.again(d) // it did not get it
			return
		}
		now := h.wall()
		d.flying, d.wait, d.next = false, 0, now.Add(time.Duration(d.Every)*time.Minute)
		h.plan()
		if d.Every < 60 {
			return // not kept: a router would write its flash memory each time
		}
		h.fetched[fetchedKey(k.Name, d.Wish)] = now
		if h.saved != nil {
			h.saved()
		}
	}
}

func (h *Host) again(d *download) {
	d.wait = min(max(2*d.wait, soon), time.Duration(d.Every)*time.Minute)
	d.flying, d.next = false, h.wall().Add(d.wait)
	h.plan()
}

// Anew has the downloads of an extension fetched and its timers begin now, as
// its code is new.
func (h *Host) Anew(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for key := range h.fetched {
		if strings.HasPrefix(key, match.ExtensionKey(name)+" ") {
			delete(h.fetched, key)
		}
	}
	if k := h.have[match.ExtensionKey(name)]; k != nil {
		for _, d := range k.loads {
			d.next, d.wait = time.Time{}, 0
		}
		h.refetch(k)
	} else if h.saved != nil {
		h.saved()
	}
}

// opens reports whether a storage is open now that was not before.
func opens(before, now []string) bool {
	return slices.ContainsFunc(now, func(door string) bool {
		kind, _, _ := strings.Cut(door, " ")
		return (kind == WishStorage || kind == WishShared) && !slices.Contains(before, door)
	})
}

// refetch has the downloads of k fetched now: what became of the last ones is
// gone. h.mu is held.
func (h *Host) refetch(k *known) {
	for _, w := range k.wishes {
		if w.Kind == WishDownload {
			delete(h.fetched, fetchedKey(k.Name, w))
		}
	}
	for _, d := range k.loads {
		if d.Kind == WishDownload {
			d.next, d.wait = time.Time{}, 0
		}
	}
	h.plan()
	if h.saved != nil {
		h.saved()
	}
}
