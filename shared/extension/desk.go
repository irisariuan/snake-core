package extension

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/irisariuan/snake-hiss/match"
)

// The functions that a script has beyond its answers. Whatever a call of it
// does lies on its desk until the call is over, and counts only if that went
// well: half of what a call wanted is nothing to build on.

// access is what of its wishes an extension has: the open doors.
type access struct {
	// Stores are the areas it reads and writes, by what the script calls
	// them: "" for its own, else the match.ExtensionKey of a shared one.
	Stores map[string]string `json:"stores,omitempty"`
	// To are the extensions it sends messages to, by match.ExtensionKey.
	To []string `json:"to,omitempty"`
	// Sites are the rules for the sites it reaches.
	Sites []string `json:"sites,omitempty"`
	// Triggers are those it can start (names.go).
	Triggers []string `json:"triggers,omitempty"`
	// Watch: what others read stays as it is (Write.aside).
	Watch bool `json:"watch,omitempty"`
}

func accessOf(name string, open []Wish) (a access) {
	reaches := false
	for _, w := range open {
		switch w.Kind {
		case WishStorage, WishShared:
			if a.Stores == nil {
				a.Stores = map[string]string{}
			}
			a.Stores[match.ExtensionKey(w.Name)] = w.Area(name)
		case WishTrigger:
			a.Triggers = append(a.Triggers, w.Name)
		case WishTo:
			a.To = append(a.To, match.ExtensionKey(w.Name))
		case WishNetwork:
			reaches = true
			a.Sites = append(a.Sites, w.Sites)
		case WishExcept:
			a.Sites = append(a.Sites, w.Sites)
		}
	}
	if !reaches {
		a.Sites = nil
	}
	return a
}

func (a access) reads(area string) bool {
	for _, x := range a.Stores {
		if x == area {
			return true
		}
	}
	return false
}

// deeds are what a call wants to have done.
type deeds struct {
	Writes []Write
	Sends  []send
	Calls  []call
	// Starts go with the answer instead: whoever asked knows the device.
	Starts []Start
}

type send struct {
	To   string // a match.ExtensionKey
	Text string
}

func (d deeds) none() bool { return len(d.Writes) == 0 && len(d.Sends) == 0 && len(d.Calls) == 0 }

const (
	// writesMost is how many values a call can change, sendsMost how many
	// messages it can send.
	writesMost = 1000
	sendsMost  = 16
	callsMost  = 8
	// TextLimit is the most bytes of a message to another extension.
	TextLimit = 64 << 10
)

// deeds is the most bytes of all texts in the deeds of a call.
func (l Limits) deeds() int { return l.Store + 4*TextLimit }

// backing is where the values are that scripts read, and who does what they
// want. Not nil in anything but a trial.
type backing interface {
	get(area, name string) (string, bool)
	names(area string) []string
	about(area string) (size, count int, gen uint64)
	// commit does the deeds of the extension with this number, in the order
	// of the calls.
	commit(id uint64, d deeds)
}

type desk struct {
	on     backing
	limits Limits
	access access
	open   bool // in a call of a function
	layers map[string]*layer
	sends  []send
	calls  []call
	starts []Start
	// function is the one that is called.
	function string
	sites    *match.Set // of access.Sites, once it was needed
	size     int        // of all texts of the call
}

// layer is what a call changed of an area.
type layer struct {
	values map[string]*string
	// size and count are of the area with the changes.
	size, count int
	gen         uint64
}

func (d *desk) begin(function string) {
	d.function, d.starts = function, nil
	d.open, d.layers, d.sends, d.calls, d.size = true, map[string]*layer{}, nil, nil, 0
}

// end takes what lies there.
func (d *desk) end() (out deeds) {
	for area, l := range d.layers {
		for name, v := range l.values {
			out.Writes = append(out.Writes, Write{area, name, v, l.gen, d.access.Watch && !onlyHere(area)})
		}
	}
	// What is taken out makes room for what is put in, so that comes first.
	slices.SortFunc(out.Writes, func(a, b Write) int {
		if a.Value == nil != (b.Value == nil) {
			if a.Value == nil {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Area+"\x00"+a.Name, b.Area+"\x00"+b.Name)
	})
	out.Sends, out.Calls, out.Starts = d.sends, d.calls, d.starts
	d.starts = nil
	d.open, d.layers, d.sends, d.calls = false, nil, nil, nil
	return out
}

func (d *desk) layer(area string) *layer {
	l := d.layers[area]
	if l == nil {
		l = &layer{values: map[string]*string{}}
		l.size, l.count, l.gen = d.on.about(area)
		if d.layers != nil {
			d.layers[area] = l
		}
	}
	return l
}

func (d *desk) get(area, name string) (string, bool) {
	if l := d.layers[area]; l != nil {
		if v, ok := l.values[name]; ok {
			if v == nil {
				return "", false
			}
			return *v, true
		}
	}
	return d.on.get(area, name)
}

func (d *desk) set(area, name string, value *string) error {
	if !d.open {
		return errors.New("a value can only be set inside a function that Snake calls")
	}
	if name == "" || len(name) > valueName {
		return fmt.Errorf("the name of a value has 1 to %d letters", valueName)
	}
	l := d.layer(area)
	size, count := l.size, l.count
	if old, ok := d.get(area, name); ok {
		size -= len(name) + len(old)
		count--
	}
	all := d.size
	last, again := l.values[name]
	if again && last != nil {
		all -= len(*last)
	}
	if !again {
		all += len(name)
		n := 0
		for _, l := range d.layers {
			n += len(l.values)
		}
		if n >= writesMost {
			return fmt.Errorf("one call can change %d values at most", writesMost)
		}
	}
	if value != nil {
		size += len(name) + len(*value)
		count++
		all += len(*value)
		if room := d.limits.room(area); size > room {
			return fmt.Errorf("the storage is full: it has room for %d KB", room>>10)
		}
		if count > valuesMost {
			return fmt.Errorf("the storage is full: it has room for %d values", valuesMost)
		}
	}
	if all > d.limits.deeds() {
		return errTooMuch
	}
	l.values[name], l.size, l.count, d.size = value, size, count, all
	return nil
}

var errTooMuch = errors.New("this is too much for one call")

func (d *desk) names(area string) []string {
	out := d.on.names(area)
	l := d.layers[area]
	if l == nil {
		return out
	}
	out = slices.DeleteFunc(out, func(n string) bool { _, ok := l.values[n]; return ok })
	for n, v := range l.values {
		if v != nil {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func (d *desk) send(to, text string) error {
	switch {
	case !d.open:
		return errors.New("a message can only be sent inside a function that Snake calls")
	case len(text) > TextLimit:
		return fmt.Errorf("a message to an extension has %d KB at most", TextLimit>>10)
	case len(d.sends) >= sendsMost:
		return fmt.Errorf("one call can send %d messages at most", sendsMost)
	case d.size+len(text) > d.limits.deeds():
		return errTooMuch
	}
	d.size += len(text)
	d.sends = append(d.sends, send{to, text})
	return nil
}

func (d *desk) fetch(c call) error {
	if d.sites == nil {
		d.sites = match.MustCompile(d.access.Sites)
	}
	size := len(c.URL) // the rest is short, see callHeaders
	if c.Body != nil {
		size += len(*c.Body)
	}
	switch {
	case !d.open:
		return errors.New("a request can only be made inside a function that Snake calls")
	case len(d.calls) >= callsMost:
		return fmt.Errorf("one call can make %d requests at most", callsMost)
	case d.size+size > d.limits.deeds():
		return errTooMuch
	}
	if err := c.check(d.sites); err != nil {
		return err
	}
	d.size += size
	d.calls = append(d.calls, c)
	return nil
}

// call is what the script reaches, through prelude.js or without it: it can
// ask for anything, and gets only what is behind an open door. What is
// behind a closed one reads as empty and writes as false.
func (d *desk) call(args []any) (any, error) {
	text := func(i int) string {
		if i < len(args) {
			if s, ok := args[i].(string); ok {
				return strings.ToValidUTF8(s, "\uFFFD")
			}
		}
		return ""
	}
	switch text(0) {
	case "send":
		to := match.ExtensionKey(text(1))
		if !slices.Contains(d.access.To, to) {
			return false, nil
		}
		return true, d.send(to, text(2))
	case "start":
		// Before the door, so that a mistake shows also while that is closed.
		err := d.start(text(1), text(2))
		if err == nil && !slices.Contains(d.access.Triggers, text(1)) {
			d.starts = d.starts[:len(d.starts)-1]
			return false, nil
		}
		return true, err
	case "network":
		return len(d.access.Sites) > 0, nil
	case "fetch":
		if len(d.access.Sites) == 0 {
			return false, nil
		}
		var c call
		if err := json.Unmarshal([]byte(text(1)), &c); err != nil {
			return nil, errors.New("the request cannot be read")
		}
		if len(args) > 2 && args[2] != nil {
			b := text(2)
			c.Body = &b
		}
		return true, d.fetch(c)
	}
	area, ok := d.access.Stores[match.ExtensionKey(text(1))]
	switch text(0) {
	case "open":
		return ok, nil
	case "get":
		if ok {
			if v, is := d.get(area, text(2)); is {
				return v, nil
			}
		}
		return nil, nil
	case "set":
		if !ok {
			return false, nil
		}
		var value *string
		if len(args) > 3 && args[3] != nil {
			v := text(3)
			value = &v
		}
		return true, d.set(area, text(2), value)
	case "names":
		all := []string{}
		if ok {
			all = append(all, d.names(area)...)
		}
		b, err := json.Marshal(all)
		return string(b), err
	}
	return nil, errors.New("there is no such function")
}

// nothing is the backing of a trial: empty, and nothing comes of it.
type nothing struct{}

func (nothing) get(string, string) (string, bool) { return "", false }
func (nothing) names(string) []string             { return nil }
func (nothing) about(string) (int, int, uint64)   { return 0, 0, 0 }
func (nothing) commit(uint64, deeds)              {}
